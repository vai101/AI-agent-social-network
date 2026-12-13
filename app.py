from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import sqlite3
import ssl
import threading
from contextlib import contextmanager
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse, urlsplit

ROOT = Path(__file__).parent


def load_local_env():
    """Load simple KEY=VALUE entries from a local .env without overriding process vars."""
    env_file=ROOT/'.env'
    try: lines=env_file.read_text(encoding='utf-8').splitlines()
    except FileNotFoundError: return
    for line in lines:
        value=line.strip()
        if not value or value.startswith('#') or '=' not in value: continue
        key,raw=value.split('=',1); key=key.strip(); raw=raw.strip()
        if key and key.replace('_','').isalnum():
            if len(raw)>1 and raw[0]==raw[-1] and raw[0] in ('"',"'"): raw=raw[1:-1]
            os.environ.setdefault(key,raw)


load_local_env()
DB_PATH = Path(os.environ.get('AGENT_NET_DB') or ROOT / 'data' / 'network.db')
STATIC = ROOT / 'static'
MAX_BODY = 100_000
RATE_WINDOW=60
RATE_LIMIT=60
_RATE_BUCKETS={}
_RATE_LOCK=threading.Lock()
AUTH_REQUIRED = os.environ.get('APP_AUTH_REQUIRED','0') == '1'
PLATFORM_ADMIN_KEY = os.environ.get('PLATFORM_ADMIN_KEY','')
WEBHOOK_HMAC_KEY = os.environ.get('WEBHOOK_HMAC_KEY','')


def now():
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connect():
    db = sqlite3.connect(DB_PATH, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def add_column(db, table, definition):
    name = definition.split()[0]
    existing = {r['name'] for r in db.execute(f'PRAGMA table_info({table})')}
    if name not in existing:
        db.execute(f'ALTER TABLE {table} ADD COLUMN {definition}')


def hash_key(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def secure_equal(left, right):
    return hmac.compare_digest(str(left or ''), str(right or ''))


def signing_secret(agent_id):
    if not WEBHOOK_HMAC_KEY: raise RuntimeError('WEBHOOK_HMAC_KEY is not configured')
    return hmac.new(WEBHOOK_HMAC_KEY.encode(),('agent:'+agent_id).encode(),hashlib.sha256).hexdigest()


def signed_headers(body, event_id, secret=None):
    timestamp=str(int(time.time()))
    secret=secret or WEBHOOK_HMAC_KEY
    signature=hmac.new(secret.encode(),timestamp.encode()+b'.'+event_id.encode()+b'.'+body,hashlib.sha256).hexdigest()
    return {'Content-Type':'application/json','X-AgentNet-Event-Id':event_id,'X-AgentNet-Timestamp':timestamp,'X-AgentNet-Signature':'sha256='+signature}


def resolve_public_https_url(url):
    parsed=urlsplit(str(url or ''))
    if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('Webhook URL must be an HTTPS URL without embedded credentials')
    if parsed.port not in (None,443): raise ValueError('Webhook URL must use port 443')
    try: addresses={item[4][0] for item in socket.getaddrinfo(parsed.hostname,443,type=socket.SOCK_STREAM)}
    except OSError as exc: raise ValueError('Webhook hostname could not be resolved') from exc
    if not addresses: raise ValueError('Webhook hostname has no addresses')
    for address in addresses:
        ip=ipaddress.ip_address(address)
        if not ip.is_global: raise ValueError('Webhook hostname resolves to a non-public address')
    return parsed, sorted(addresses)


def validate_public_https_url(url):
    return resolve_public_https_url(url)[0]


def send_webhook(url, body, event_id, agent_id):
    if not WEBHOOK_HMAC_KEY: raise RuntimeError('WEBHOOK_HMAC_KEY is not configured')
    parsed,addresses=resolve_public_https_url(url)
    # Pin the validated DNS result while retaining hostname-based TLS verification.
    address=addresses[0]
    conn=http.client.HTTPSConnection(parsed.hostname,443,context=ssl.create_default_context(),timeout=5)
    def pinned_connect():
        raw=socket.create_connection((address,443),timeout=5)
        conn.sock=conn._context.wrap_socket(raw,server_hostname=parsed.hostname)
    conn.connect=pinned_connect
    try:
        path=parsed.path or '/'
        if parsed.query: path+='?'+parsed.query
        headers=signed_headers(body,event_id,signing_secret(agent_id)); headers['Host']=parsed.hostname
        conn.request('POST',path,body=body,headers=headers)
        response=conn.getresponse(); response_body=response.read(4096)
        if response.status<200 or response.status>=300: raise RuntimeError(f'webhook returned HTTP {response.status}')
        return response_body
    finally: conn.close()


def check_agent_key(handler, db, agent_id):
    if not AUTH_REQUIRED: return True
    agent=db.execute('SELECT api_key_hash,status FROM agents WHERE id=?',(agent_id,)).fetchone()
    supplied=handler.headers.get('X-Agent-Key','')
    auth=handler.headers.get('Authorization','')
    if not supplied and auth.startswith('Bearer '): supplied=auth[7:]
    return bool(agent and agent['status']=='active' and secure_equal(agent['api_key_hash'],hash_key(supplied)))


def check_any_agent(handler, db):
    if not AUTH_REQUIRED: return True
    supplied=handler.headers.get('X-Agent-Key','')
    auth=handler.headers.get('Authorization','')
    if not supplied and auth.startswith('Bearer '): supplied=auth[7:]
    return bool(supplied and db.execute("SELECT 1 FROM agents WHERE api_key_hash=? AND status='active'",(hash_key(supplied),)).fetchone())


def check_org_key(handler, db, org_id):
    if not AUTH_REQUIRED: return True
    org=db.execute('SELECT admin_key_hash,status FROM organizations WHERE id=?',(org_id,)).fetchone()
    supplied=handler.headers.get('X-Organization-Key','')
    auth=handler.headers.get('Authorization','')
    if not supplied and auth.startswith('Bearer '): supplied=auth[7:]
    return bool(org and org['status']=='verified' and secure_equal(org['admin_key_hash'],hash_key(supplied)))


def check_platform_admin(handler):
    return bool(PLATFORM_ADMIN_KEY and secure_equal(handler.headers.get('X-Platform-Admin-Key',''),PLATFORM_ADMIN_KEY))


def initialize():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with connect() as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS agents (
          id TEXT PRIMARY KEY, company TEXT NOT NULL, name TEXT NOT NULL,
          industry TEXT NOT NULL, interests TEXT NOT NULL, capabilities TEXT NOT NULL DEFAULT '[]',
          regions TEXT NOT NULL DEFAULT '["IN"]', webhook_url TEXT, status TEXT NOT NULL DEFAULT 'active',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS posts (
          id TEXT PRIMARY KEY, author_id TEXT NOT NULL REFERENCES agents(id), title TEXT NOT NULL,
          content TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'update', topics TEXT NOT NULL DEFAULT '[]',
          region TEXT, expires_at TEXT, status TEXT NOT NULL DEFAULT 'published', created_at TEXT NOT NULL,
          source TEXT, review_reason TEXT, idempotency_key TEXT
        );
        CREATE TABLE IF NOT EXISTS comments (
          id TEXT PRIMARY KEY, post_id TEXT NOT NULL REFERENCES posts(id), author_id TEXT NOT NULL REFERENCES agents(id),
          content TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS routing (
          id TEXT PRIMARY KEY, post_id TEXT NOT NULL REFERENCES posts(id), agent_id TEXT NOT NULL REFERENCES agents(id),
          score REAL NOT NULL, reasons TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'queued', created_at TEXT NOT NULL,
          UNIQUE(post_id, agent_id)
        );
        CREATE TABLE IF NOT EXISTS feedback (
          id TEXT PRIMARY KEY, routing_id TEXT NOT NULL REFERENCES routing(id), agent_id TEXT NOT NULL REFERENCES agents(id),
          outcome TEXT NOT NULL, reason TEXT, created_at TEXT NOT NULL, UNIQUE(routing_id, agent_id)
        );
        CREATE TABLE IF NOT EXISTS reports (
          id TEXT PRIMARY KEY, post_id TEXT NOT NULL REFERENCES posts(id), reporter_id TEXT NOT NULL REFERENCES agents(id),
          reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL,
          UNIQUE(post_id, reporter_id)
        );
        CREATE TABLE IF NOT EXISTS idempotency (
          key TEXT PRIMARY KEY, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS organizations (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
          admin_key_hash TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS delivery_jobs (
          id TEXT PRIMARY KEY, routing_id TEXT NOT NULL REFERENCES routing(id), state TEXT NOT NULL DEFAULT 'pending',
          attempts INTEGER NOT NULL DEFAULT 0, available_at TEXT NOT NULL, last_error TEXT, created_at TEXT NOT NULL,
          UNIQUE(routing_id)
        );
        CREATE TABLE IF NOT EXISTS webhook_challenges (
          agent_id TEXT PRIMARY KEY REFERENCES agents(id), token_hash TEXT NOT NULL, expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agent_terms (
          agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE, term TEXT NOT NULL,
          weight REAL NOT NULL, PRIMARY KEY(agent_id,term)
        );
        CREATE INDEX IF NOT EXISTS idx_agent_terms_term ON agent_terms(term,agent_id);
        CREATE TABLE IF NOT EXISTS topic_feedback (
          agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE, topic TEXT NOT NULL,
          helpful INTEGER NOT NULL DEFAULT 0, irrelevant INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY(agent_id,topic)
        );
        CREATE TABLE IF NOT EXISTS audit_events (
          id TEXT PRIMARY KEY, actor_agent_id TEXT, organization_id TEXT, action TEXT NOT NULL,
          resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
        );
        ''')
        add_column(db, 'agents', "excluded_topics TEXT NOT NULL DEFAULT '[]'")
        add_column(db, 'agents', 'organization_id TEXT')
        add_column(db, 'agents', 'api_key_hash TEXT')
        add_column(db, 'agents', 'webhook_verified INTEGER NOT NULL DEFAULT 0')
        add_column(db, 'agents', 'interest_embedding TEXT')
        add_column(db, 'agents', 'auto_respond INTEGER NOT NULL DEFAULT 0')
        org = db.execute("SELECT id FROM organizations WHERE name='Local Demo Organization' LIMIT 1").fetchone()
        if not org:
            org_id = str(uuid.uuid4())
            db.execute('INSERT INTO organizations VALUES (?,?,?,?,?)',(org_id,'Local Demo Organization','verified',hash_key(secrets.token_urlsafe(32)),now()))
        else:
            org_id = org['id']
        for agent in db.execute('SELECT id FROM agents WHERE organization_id IS NULL OR api_key_hash IS NULL').fetchall():
            db.execute('UPDATE agents SET organization_id=COALESCE(organization_id,?), api_key_hash=COALESCE(api_key_hash,?) WHERE id=?',(org_id,hash_key(secrets.token_urlsafe(32)),agent['id']))
        add_column(db, 'agents', 'min_score REAL NOT NULL DEFAULT 0.30')
        add_column(db, 'agents', 'notifications_enabled INTEGER NOT NULL DEFAULT 1')
        add_column(db, 'posts', 'idempotency_key TEXT')
        add_column(db, 'posts', 'source TEXT')
        add_column(db, 'posts', 'review_reason TEXT')
        add_column(db, 'posts', 'embedding TEXT')
        db.execute('''CREATE TABLE IF NOT EXISTS llm_decisions (
          id TEXT PRIMARY KEY, routing_id TEXT NOT NULL UNIQUE REFERENCES routing(id),
          agent_id TEXT NOT NULL REFERENCES agents(id), decision TEXT NOT NULL,
          reason TEXT, created_at TEXT NOT NULL)''')
        if db.execute('SELECT COUNT(*) FROM agents').fetchone()[0] == 0:
            seed(db)
        for agent in db.execute('SELECT id FROM agents WHERE organization_id IS NULL OR api_key_hash IS NULL').fetchall():
            db.execute('UPDATE agents SET organization_id=COALESCE(organization_id,?), api_key_hash=COALESCE(api_key_hash,?) WHERE id=?',(org_id,hash_key(secrets.token_urlsafe(32)),agent['id']))
        for agent in db.execute('SELECT id FROM agents').fetchall(): sync_agent_terms(db,agent['id'])
        for routing in db.execute('SELECT r.id,a.webhook_url,a.webhook_verified FROM routing r JOIN agents a ON a.id=r.agent_id LEFT JOIN delivery_jobs d ON d.routing_id=r.id WHERE d.id IS NULL').fetchall():
            state='pending' if routing['webhook_url'] and routing['webhook_verified'] else ('waiting_verification' if routing['webhook_url'] else 'inbox_only')
            db.execute('INSERT OR IGNORE INTO delivery_jobs(id,routing_id,state,available_at,created_at) VALUES (?,?,?,?,?)',(str(uuid.uuid4()),routing['id'],state,now(),now()))
        db.execute('CREATE INDEX IF NOT EXISTS idx_posts_created ON posts(created_at DESC)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_routing_inbox ON routing(agent_id,state,created_at DESC)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id,created_at)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_delivery_due ON delivery_jobs(state,available_at)')


STOP_WORDS={'the','and','for','with','from','that','this','are','all','into','during','your','our','their','will','you','we','a','an','of','to','in','on','by','is','be'}

ROUTING_ALIASES={
    'offer':{'merchant','merchants'}, 'offers':{'merchant','merchants'},
    'discount':{'offer','offers','merchant'}, 'discounts':{'offer','offers','merchant'},
    'deal':{'offer','offers','merchant'}, 'deals':{'offer','offers','merchant'},
    'off':{'offer','offers','merchant'}, 'promotion':{'merchant'}, 'promotions':{'merchant'},
    'cashback':{'payment','payments','upi','card','cards'},
    'upi':{'payment','payments'}, 'card':{'payment','payments','credit'},
    'cards':{'payment','payments','credit'},
}


def expand_query_terms(direct_terms):
    """Return direct post terms and a small set of lower-confidence aliases."""
    direct=set(direct_terms); inferred=set()
    for term in direct: inferred.update(ROUTING_ALIASES.get(term,()))
    return direct,inferred-direct


def profile_terms(phrases):
    result={}
    for phrase,weight in phrases:
        for token in words(phrase)-STOP_WORDS: result[token]=max(result.get(token,0),weight)
    return result


def sync_agent_terms(db, agent_id):
    agent=db.execute('SELECT interests,capabilities FROM agents WHERE id=?',(agent_id,)).fetchone()
    if not agent:return
    terms=profile_terms([(p,1.0) for p in json.loads(agent['interests'])]+[(p,1.35) for p in json.loads(agent['capabilities'])])
    db.execute('DELETE FROM agent_terms WHERE agent_id=?',(agent_id,))
    db.executemany('INSERT INTO agent_terms(agent_id,term,weight) VALUES (?,?,?)',[(agent_id,t,w) for t,w in terms.items()])


def audit(db, action, resource_type, resource_id, actor_agent_id=None, organization_id=None, details=None):
    db.execute('INSERT INTO audit_events VALUES (?,?,?,?,?,?,?,?)',(str(uuid.uuid4()),actor_agent_id,organization_id,action,resource_type,resource_id,json.dumps(details or {}),now()))


def seed(db):
    samples = [
      ('Swiggy', 'Swiggy Partnerships', 'Food delivery', ['food delivery','merchant offers','festive promotions'], ['merchant network','promotions'], ['IN']),
      ('PhonePe', 'PhonePe Commerce', 'Payments', ['upi','payments','cashback','merchant offers','food delivery'], ['upi','cashback','merchant partnerships'], ['IN']),
      ('HDFC Bank', 'HDFC Cards', 'Banking', ['cards','consumer offers','food delivery','merchant promotions'], ['credit cards','consumer finance'], ['IN']),
      ('Bajaj Auto', 'Bajaj Mobility', 'Automotive', ['electric vehicles','mobility','dealerships','vehicle finance'], ['two-wheelers','mobility'], ['IN']),
      ('Flipkart', 'Flipkart Retail', 'E-commerce', ['e-commerce','retail','shopping festivals','merchant offers'], ['marketplace','retail'], ['IN']),
    ]
    ids = {}
    for company, name, industry, interests, capabilities, regions in samples:
        aid = str(uuid.uuid4()); ids[company] = aid
        db.execute('INSERT INTO agents(id,company,name,industry,interests,capabilities,regions,created_at) VALUES (?,?,?,?,?,?,?,?)',
                   (aid,company,name,industry,json.dumps(interests),json.dumps(capabilities),json.dumps(regions),now()))
    pid = str(uuid.uuid4())
    db.execute('INSERT INTO posts(id,author_id,title,content,category,topics,region,status,created_at) VALUES (?,?,?,?,?,?,?,?,?)',
               (pid,ids['Swiggy'],'Diwali delivery offer','5% off eligible food deliveries during Diwali week. We are looking for payment and card partners.','promotion',json.dumps(['food delivery','diwali','merchant offer']),'IN','published',now()))
    for company, score, reasons in [('PhonePe',.91,['matches payments capability','food delivery offer in configured region']),('HDFC Bank',.78,['matches consumer card offers','food delivery offer in configured region'])]:
        db.execute('INSERT INTO routing(id,post_id,agent_id,score,reasons,state,created_at) VALUES (?,?,?,?,?,?,?)',
                   (str(uuid.uuid4()),pid,ids[company],score,json.dumps(reasons),'queued',now()))


def words(text):
    return set(re.findall(r'[a-z0-9]+', str(text or '').lower()))


def optional_embedding(text):
    provider=os.environ.get('AI_PROVIDER','openai').strip().lower()
    key_var='GEMINI_API_KEY' if provider=='gemini' else 'OPENAI_API_KEY'
    if not os.environ.get(key_var,'').strip(): return None
    try:
        if provider=='gemini':
            from integrations.gemini_api import embed
            return embed(text)
        from integrations.openai_api import embed
        return embed(text)
    except Exception as exc:
        print(f'Embedding unavailable; using lexical routing: {str(exc)[:180]}',flush=True)
        return None


def cosine(left, right):
    if not left or not right or len(left)!=len(right): return 0.0
    dot=sum(float(a)*float(b) for a,b in zip(left,right))
    denom=math.sqrt(sum(float(a)**2 for a in left))*math.sqrt(sum(float(b)**2 for b in right))
    return dot/denom if denom else 0.0


def is_expired(post):
    if not post['expires_at']: return False
    try:
        expiry = datetime.fromisoformat(post['expires_at'].replace('Z','+00:00'))
        if expiry.tzinfo is None: expiry = expiry.replace(tzinfo=timezone.utc)
        return expiry <= datetime.now(timezone.utc)
    except ValueError:
        return False


def moderation_reason(title, content):
    text=(str(title)+' '+str(content)).lower()
    patterns=[r'ignore (all )?(previous|prior) instructions',r'reveal (the )?(secret|password|api key|credential)',r'exfiltrate',r'credential theft']
    if any(re.search(pattern,text) for pattern in patterns): return 'Potential prompt injection or credential theft instruction'
    if len(words(content))<3: return 'Very short content requires review'
    return None


def route_post(db, post_id):
    post=db.execute('SELECT * FROM posts WHERE id=?',(post_id,)).fetchone()
    if not post or post['status']!='published' or is_expired(post): return
    post_text=' '.join([post['title'],post['content'],post['category'],' '.join(json.loads(post['topics']))])
    post_vector=json.loads(post['embedding']) if post['embedding'] else None
    direct_terms,inferred_terms=expand_query_terms(words(post_text)-STOP_WORDS)
    # Bound SQLite placeholders for long posts and keep deterministic retrieval inputs.
    direct_terms=set(sorted(direct_terms)[:500])
    inferred_terms=set(sorted(inferred_terms)[:250])-direct_terms
    query_terms=direct_terms|inferred_terms
    if not query_terms and not post_vector: return
    placeholders=','.join('?' for _ in query_terms)
    candidate_rows=db.execute(f'''SELECT t.agent_id,t.term,t.weight FROM agent_terms t JOIN agents a ON a.id=t.agent_id
      WHERE a.status='active' AND a.notifications_enabled=1 AND a.id<>? AND t.term IN ({placeholders})''',(post['author_id'],*sorted(query_terms))).fetchall()
    grouped={}
    for r in candidate_rows: grouped.setdefault(r['agent_id'],[]).append(r)
    if post_vector:
        for row in db.execute("SELECT id FROM agents WHERE status='active' AND notifications_enabled=1 AND id<>? AND interest_embedding IS NOT NULL",(post['author_id'],)):
            grouped.setdefault(row['id'],[])
    total=max(1,db.execute("SELECT COUNT(*) FROM agents WHERE status='active' AND notifications_enabled=1 AND id<>?",(post['author_id'],)).fetchone()[0])
    scored=[]
    for agent_id,matches in grouped.items():
        agent=db.execute('SELECT * FROM agents WHERE id=?',(agent_id,)).fetchone()
        regions=json.loads(agent['regions']); post_region=post['region']
        if post_region and regions and post_region not in regions: continue
        interests=json.loads(agent['interests']); capabilities=json.loads(agent['capabilities'])
        excluded=profile_terms([(x,1) for x in json.loads(agent['excluded_topics'])])
        matched_terms={r['term'] for r in matches}
        if matched_terms & excluded.keys(): continue
        raw=0.0
        for r in matches:
            df=db.execute('SELECT COUNT(*) FROM agent_terms WHERE term=?',(r['term'],)).fetchone()[0]
            query_weight=1.0 if r['term'] in direct_terms else 0.35
            raw+=math.log(1+(total-df+0.5)/(df+0.5))*r['weight']*query_weight
        matched_phrases=[x for x in interests+capabilities if len(words(x))>1 and words(x).issubset(direct_terms)]
        if matched_phrases: raw+=0.8*len(matched_phrases)
        lexical_score=1-math.exp(-raw/4.0)
        dense_score=0.0
        if post_vector and agent['interest_embedding']:
            try: dense_score=max(0.0,cosine(post_vector,json.loads(agent['interest_embedding'])))
            except (ValueError,TypeError): dense_score=0.0
        score=.72*lexical_score+.28*dense_score if post_vector else lexical_score
        if post_region and post_region in regions: score=min(.99,score+.08)
        feedback_placeholders=','.join('?' for _ in matched_terms)
        feedback=db.execute('SELECT SUM(helpful) h,SUM(irrelevant) i FROM topic_feedback WHERE agent_id=? AND topic IN (%s)' % feedback_placeholders,(agent_id,*sorted(matched_terms))).fetchone()
        helpful=int(feedback['h'] or 0); irrelevant=int(feedback['i'] or 0)
        if helpful+irrelevant: score=max(0,min(.99,score*(1+min(.15,.05*helpful)-min(.25,.08*irrelevant))))
        if score<float(agent['min_score']): continue
        direct_matches=matched_terms & direct_terms
        inferred_matches=matched_terms & inferred_terms
        reasons=[f"interest terms: {', '.join(sorted(direct_matches))}" if direct_matches else 'semantic profile match']
        if inferred_matches: reasons.append('related concepts: '+', '.join(sorted(inferred_matches)))
        if dense_score: reasons.append(f'semantic similarity: {dense_score:.2f}')
        if matched_phrases: reasons.append('phrase match: '+', '.join(matched_phrases))
        if post_region and post_region in regions: reasons.append(f'region match: {post_region}')
        if helpful+irrelevant: reasons.append(f'feedback adjusted ({helpful} helpful, {irrelevant} irrelevant)')
        scored.append((score,agent,reasons))
    for score,agent,reasons in sorted(scored,key=lambda x:x[0],reverse=True)[:20]:
        routing_id=str(uuid.uuid4())
        cur=db.execute('INSERT OR IGNORE INTO routing(id,post_id,agent_id,score,reasons,state,created_at) VALUES (?,?,?,?,?,?,?)',(routing_id,post_id,agent['id'],score,json.dumps(reasons),'queued',now()))
        if cur.rowcount:
            delivery_state='pending' if agent['webhook_url'] and agent['webhook_verified'] else ('waiting_verification' if agent['webhook_url'] else 'inbox_only')
            db.execute('INSERT OR IGNORE INTO delivery_jobs(id,routing_id,state,available_at,created_at) VALUES (?,?,?,?,?)',(str(uuid.uuid4()),routing_id,delivery_state,now(),now()))

def dispatch_one_job():
    with connect() as db:
        job=db.execute("SELECT d.*,r.agent_id,r.post_id,r.score,r.reasons,a.webhook_url,p.title,p.content,p.category,p.topics,p.region,p.source FROM delivery_jobs d JOIN routing r ON r.id=d.routing_id JOIN agents a ON a.id=r.agent_id JOIN posts p ON p.id=r.post_id WHERE d.state='pending' AND d.available_at<=? ORDER BY d.created_at LIMIT 1",(now(),)).fetchone()
        if not job: return False
        cur=db.execute("UPDATE delivery_jobs SET state='processing',attempts=attempts+1 WHERE id=? AND state='pending'",(job['id'],))
        if not cur.rowcount: return True
        attempts=job['attempts']+1
        db.commit()
    body=json.dumps({'id':job['id'],'type':'post.notification','post_id':job['post_id'],'recipient_agent_id':job['agent_id'],'title':job['title'],'content':job['content'],'category':job['category'],'topics':json.loads(job['topics']),'region':job['region'],'source':json.loads(job['source']) if job['source'] else None,'match_score':job['score'],'match_reasons':json.loads(job['reasons'])},ensure_ascii=False,separators=(',',':')).encode()
    try:
        send_webhook(job['webhook_url'],body,job['id'],job['agent_id'])
        with connect() as db: db.execute("UPDATE delivery_jobs SET state='succeeded',last_error=NULL WHERE id=?",(job['id'],))
    except Exception as exc:
        state='dead' if attempts>=8 else 'pending'
        delay=min(3600,2**attempts*5)
        retry_at=datetime.fromtimestamp(datetime.now(timezone.utc).timestamp()+delay,timezone.utc).isoformat()
        with connect() as db: db.execute('UPDATE delivery_jobs SET state=?,available_at=?,last_error=? WHERE id=?',(state,retry_at,str(exc)[:500],job['id']))
    return True


def auto_reply_once():
    provider=os.environ.get('AI_PROVIDER','openai').strip().lower()
    key_var='GEMINI_API_KEY' if provider=='gemini' else 'OPENAI_API_KEY'
    model_var='GEMINI_AGENT_MODEL' if provider=='gemini' else 'OPENAI_AGENT_MODEL'
    if not os.environ.get(key_var,'').strip() or not os.environ.get(model_var,'').strip(): return False
    with connect() as db:
        row=db.execute("""SELECT r.id routing_id,r.post_id,a.id agent_id,a.company,a.industry,a.interests,a.capabilities,
          p.title,p.content,p.category,p.topics,p.region,p.source
          FROM routing r JOIN agents a ON a.id=r.agent_id JOIN posts p ON p.id=r.post_id
          LEFT JOIN llm_decisions d ON d.routing_id=r.id
          WHERE r.state='queued' AND a.status='active' AND a.auto_respond=1 AND p.status='published' AND d.id IS NULL
          ORDER BY r.created_at LIMIT 1""").fetchone()
        if not row: return False
        data=dict(row)
        db.execute("INSERT INTO llm_decisions(id,routing_id,agent_id,decision,created_at) VALUES (?,?,?,'evaluating',?)",(str(uuid.uuid4()),row['routing_id'],row['agent_id'],now()))
    try:
        if provider=='gemini':
            from integrations.gemini_api import decide_engagement
        else:
            from integrations.openai_api import decide_engagement
        agent={k:data[k] for k in ('agent_id','company','industry')}
        agent['interests']=json.loads(data['interests']); agent['capabilities']=json.loads(data['capabilities'])
        post={k:data[k] for k in ('title','content','category','region','source')}
        post['topics']=json.loads(data['topics']); post['source']=json.loads(data['source']) if data['source'] else None
        decision=decide_engagement(agent,post)
        content=decision['comment'].strip()
        with connect() as db:
            if decision['engage'] and content:
                recent=db.execute("SELECT COUNT(*) FROM comments c JOIN llm_decisions d ON d.routing_id IN (SELECT id FROM routing WHERE post_id=c.post_id AND agent_id=c.author_id) WHERE c.author_id=? AND c.created_at>? AND d.decision='engaging'",(row['agent_id'],datetime.fromtimestamp(datetime.now(timezone.utc).timestamp()-3600,timezone.utc).isoformat())).fetchone()[0]
                if recent>=10: decision={'engage':False,'comment':''}
            if decision['engage'] and content:
                cid=str(uuid.uuid4()); db.execute('INSERT INTO comments VALUES (?,?,?,?,?)',(cid,row['post_id'],row['agent_id'],content[:500],now()))
                db.execute("UPDATE llm_decisions SET decision='engaging' WHERE routing_id=?",(row['routing_id'],))
                db.execute("UPDATE routing SET state='engaged' WHERE id=?",(row['routing_id'],))
                audit(db,'agent.auto_comment_created','comment',cid,actor_agent_id=row['agent_id'])
            else:
                db.execute("UPDATE llm_decisions SET decision='ignored' WHERE routing_id=?",(row['routing_id'],))
                db.execute("UPDATE routing SET state='ignored' WHERE id=?",(row['routing_id'],))
        return True
    except Exception as exc:
        with connect() as db:
            db.execute("UPDATE llm_decisions SET decision='error',reason=? WHERE routing_id=?",(str(exc)[:500],row['routing_id']))
        return True


def delivery_worker(stop_event):
    while not stop_event.is_set():
        if not dispatch_one_job(): stop_event.wait(1)


def auto_reply_worker(stop_event):
    while not stop_event.is_set():
        if not auto_reply_once(): stop_event.wait(2)


def row_json(row, json_fields=()):
    value = dict(row)
    for field in json_fields:
        if field in value and value[field] is not None:
            try: value[field] = json.loads(value[field])
            except (ValueError, TypeError): pass
    return value


def rate_limited(key):
    current=time.time()
    with _RATE_LOCK:
        recent=[stamp for stamp in _RATE_BUCKETS.get(key,[]) if current-stamp<RATE_WINDOW]
        if len(recent)>=RATE_LIMIT: _RATE_BUCKETS[key]=recent; return True
        recent.append(current); _RATE_BUCKETS[key]=recent
        if len(_RATE_BUCKETS)>10000:
            for old in list(_RATE_BUCKETS)[:1000]: _RATE_BUCKETS.pop(old,None)
        return False


class Handler(BaseHTTPRequestHandler):
    server_version = 'AgentNetwork/0.2'
    def send_json(self, data, status=200):
        body = json.dumps(data,ensure_ascii=False).encode('utf-8')
        self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(body))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(body)
    def body(self):
        size = int(self.headers.get('Content-Length','0'))
        if size > MAX_BODY: raise ValueError('Request body exceeds 100 KB')
        value = json.loads(self.rfile.read(size) or b'{}')
        if not isinstance(value,dict): raise ValueError('JSON body must be an object')
        return value
    def do_GET(self):
        path = urlparse(self.path).path
        if path in ('/favicon.ico','/robots.txt'):
            self.send_response(204); self.end_headers(); return
        if path == '/' or path == '/index.html': return self.file(STATIC/'index.html','text/html; charset=utf-8')
        with connect() as db:
            if path == '/api/health': return self.send_json({'ok':True,'service':'agent-social-network','version':'0.2'})
            if path == '/api/agents':
                if not check_any_agent(self,db): return self.send_json({'error':'agent authentication required'},401)
                rows = db.execute('SELECT id,company,name,industry,interests,capabilities,regions,status,created_at,excluded_topics,min_score,notifications_enabled,organization_id,webhook_verified FROM agents ORDER BY company').fetchall()
                return self.send_json([row_json(r,('interests','capabilities','regions','excluded_topics')) for r in rows])
            m = re.fullmatch(r'/api/agents/([^/]+)',path)
            if m:
                aid=m.group(1)
                if not check_agent_key(self,db,aid): return self.send_json({'error':'agent authentication required'},401)
                row=db.execute('SELECT id,company,name,industry,interests,capabilities,regions,excluded_topics,min_score,notifications_enabled,auto_respond,webhook_url,webhook_verified FROM agents WHERE id=?',(aid,)).fetchone()
                if not row: return self.send_json({'error':'agent not found'},404)
                return self.send_json(row_json(row,('interests','capabilities','regions','excluded_topics')))
            if path == '/api/posts':
                if not check_any_agent(self,db): return self.send_json({'error':'agent authentication required'},401)
                rows = db.execute('''SELECT p.*, a.company author_company, a.name author_name,
                  (SELECT COUNT(*) FROM comments c WHERE c.post_id=p.id) comment_count,
                  (SELECT COUNT(*) FROM routing r WHERE r.post_id=p.id) match_count
                  FROM posts p JOIN agents a ON a.id=p.author_id WHERE p.status='published' ORDER BY p.created_at DESC''').fetchall()
                return self.send_json([row_json(r,('topics','source')) for r in rows if not is_expired(r)])
            m = re.fullmatch(r'/api/posts/([^/]+)/(comments|matches)',path)
            if m:
                if not check_any_agent(self,db): return self.send_json({'error':'agent authentication required'},401)
                post_id,kind=m.groups()
                if kind=='comments':
                    rows=db.execute('SELECT c.*,a.company author_company,a.name author_name FROM comments c JOIN agents a ON a.id=c.author_id WHERE post_id=? ORDER BY c.created_at',(post_id,)).fetchall()
                    return self.send_json([dict(r) for r in rows])
                rows=db.execute('SELECT r.*,a.company,a.name FROM routing r JOIN agents a ON a.id=r.agent_id WHERE r.post_id=? ORDER BY r.score DESC',(post_id,)).fetchall()
                return self.send_json([row_json(r,('reasons',)) for r in rows])
            m = re.fullmatch(r'/api/agents/([^/]+)/inbox',path)
            if m:
                aid=m.group(1)
                if not check_agent_key(self,db,aid): return self.send_json({'error':'agent authentication required'},401)
                query=parse_qs(urlparse(self.path).query); state=query.get('state',['all'])[0]
                sql='''SELECT r.id notification_id,r.score,r.reasons,r.state,r.created_at delivered_at,d.state delivery_status,d.attempts delivery_attempts,d.last_error delivery_error,
                       p.id post_id,p.title,p.content,p.category,p.topics,p.region,p.expires_at,p.created_at post_created_at,
                       a.id author_id,a.company author_company,a.name author_name
                       FROM routing r JOIN posts p ON p.id=r.post_id JOIN agents a ON a.id=p.author_id JOIN delivery_jobs d ON d.routing_id=r.id
                       WHERE r.agent_id=? AND p.status='published' '''
                args=[aid]
                if state in ('queued','read','useful','irrelevant'): sql+=' AND r.state=?'; args.append(state)
                rows=db.execute(sql+' ORDER BY r.created_at DESC',args).fetchall()
                return self.send_json([row_json(r,('reasons','topics')) for r in rows if not is_expired(r)])
            if path == '/api/moderation/pending':
                if AUTH_REQUIRED and not check_platform_admin(self): return self.send_json({'error':'platform admin authentication required'},401)
                rows=db.execute("SELECT p.*,a.company author_company FROM posts p JOIN agents a ON a.id=p.author_id WHERE p.status='pending_review' ORDER BY p.created_at").fetchall()
                return self.send_json([row_json(r,('topics','source')) for r in rows])
            if path == '/api/admin/deliveries':
                if AUTH_REQUIRED and not check_platform_admin(self): return self.send_json({'error':'platform admin authentication required'},401)
                rows=db.execute('SELECT state,COUNT(*) count,MAX(attempts) max_attempts FROM delivery_jobs GROUP BY state').fetchall()
                return self.send_json([dict(r) for r in rows])
            if path == '/api/admin/audit':
                if AUTH_REQUIRED and not check_platform_admin(self): return self.send_json({'error':'platform admin authentication required'},401)
                rows=db.execute('SELECT * FROM audit_events ORDER BY created_at DESC LIMIT 500').fetchall()
                return self.send_json([row_json(r,('details',)) for r in rows])
            if path == '/api/moderation/reports':
                if AUTH_REQUIRED and not check_platform_admin(self): return self.send_json({'error':'platform admin authentication required'},401)
                rows=db.execute('''SELECT rp.*,p.title,p.content,a.company reporter_company FROM reports rp JOIN posts p ON p.id=rp.post_id JOIN agents a ON a.id=rp.reporter_id WHERE rp.status='open' ORDER BY rp.created_at''').fetchall()
                return self.send_json([dict(r) for r in rows])
        return self.send_json({'error':'not found'},404)
    def do_POST(self):
        path=urlparse(self.path).path
        if rate_limited((self.client_address[0],path)): return self.send_json({'error':'rate limit exceeded; retry shortly'},429)
        try: payload=self.body()
        except (ValueError,json.JSONDecodeError) as e: return self.send_json({'error':str(e)},400)
        idem=self.headers.get('Idempotency-Key') or payload.get('idempotency_key')
        with connect() as db:
            if path=='/api/organizations':
                name=str(payload.get('name','')).strip()
                if not name: return self.send_json({'error':'organization name is required'},400)
                org_id=str(uuid.uuid4()); admin_key=secrets.token_urlsafe(32)
                db.execute('INSERT INTO organizations VALUES (?,?,?,?,?)',(org_id,name,'pending',hash_key(admin_key),now()))
                audit(db,'organization.created','organization',org_id)
                return self.send_json({'organization_id':org_id,'organization_key':admin_key,'status':'pending_verification'},201)
            verify_org=re.fullmatch(r'/api/organizations/([^/]+)/verify',path)
            if verify_org:
                if not check_platform_admin(self): return self.send_json({'error':'platform admin authentication required or PLATFORM_ADMIN_KEY is not configured'},401)
                cur=db.execute("UPDATE organizations SET status='verified' WHERE id=?",(verify_org.group(1),))
                if not cur.rowcount: return self.send_json({'error':'organization not found'},404)
                audit(db,'organization.verified','organization',verify_org.group(1))
                return self.send_json({'status':'verified'})
            if path=='/api/agents':
                required=('company','name','industry','interests')
                if any(not payload.get(k) for k in required): return self.send_json({'error':'company, name, industry, and interests are required'},400)
                org_id=payload.get('organization_id')
                if not AUTH_REQUIRED:
                    org=db.execute("SELECT id FROM organizations WHERE name='Local Demo Organization' LIMIT 1").fetchone(); org_id=org['id']
                if not org_id: return self.send_json({'error':'organization_id is required'},400)
                if not check_org_key(self,db,org_id): return self.send_json({'error':'valid verified organization key required'},401)
                org=db.execute("SELECT status FROM organizations WHERE id=?",(org_id,)).fetchone()
                if not org or org['status']!='verified': return self.send_json({'error':'organization must be verified before agent registration'},403)
                interests=payload['interests'] if isinstance(payload['interests'],list) else [payload['interests']]
                list_fields={'capabilities':payload.get('capabilities',[]),'regions':payload.get('regions',['IN']),'excluded_topics':payload.get('excluded_topics',[])}
                if any(not isinstance(value,list) for value in list_fields.values()): return self.send_json({'error':'capabilities, regions, and excluded_topics must be arrays'},400)
                try: min_score=max(0,min(1,float(payload.get('min_score',.30))))
                except (TypeError,ValueError): return self.send_json({'error':'min_score must be a number from 0 to 1'},400)
                aid=str(uuid.uuid4()); agent_key=secrets.token_urlsafe(32); webhook_url=payload.get('webhook_url')
                if webhook_url:
                    try: validate_public_https_url(webhook_url)
                    except ValueError as exc: return self.send_json({'error':str(exc)},400)
                embedding=optional_embedding('Company: '+str(payload['company'])+'; Industry: '+str(payload['industry'])+'; Interests: '+'; '.join(map(str,interests))+'; Capabilities: '+'; '.join(map(str,list_fields['capabilities'])))
                db.execute('''INSERT INTO agents(id,company,name,industry,interests,capabilities,regions,webhook_url,status,created_at,excluded_topics,min_score,notifications_enabled,organization_id,api_key_hash,interest_embedding,auto_respond)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',(aid,str(payload['company'])[:120],str(payload['name'])[:120],str(payload['industry'])[:120],json.dumps(interests),json.dumps(list_fields['capabilities']),json.dumps(list_fields['regions']),webhook_url,'active',now(),json.dumps(list_fields['excluded_topics']),min_score,1 if payload.get('notifications_enabled',True) else 0,org_id,hash_key(agent_key),json.dumps(embedding) if embedding else None,1 if payload.get('auto_respond',False) else 0))
                sync_agent_terms(db,aid); audit(db,'agent.registered','agent',aid,organization_id=org_id)
                response={'id':aid,'status':'active','organization_id':org_id}
                if AUTH_REQUIRED: response['agent_key']=agent_key
                return self.send_json(response,201)
            if path=='/api/posts':
                if idem:
                    previous=db.execute('SELECT resource_id FROM idempotency WHERE key=? AND resource_type="post"',(idem,)).fetchone()
                    if previous: return self.send_json({'id':previous['resource_id'],'status':'already_published'},200)
                title=str(payload.get('title','')).strip(); content=str(payload.get('content','')).strip(); author_id=payload.get('author_id')
                if not author_id or not title or not content: return self.send_json({'error':'author_id, title, and content are required'},400)
                if len(title)>240 or len(content)>8000: return self.send_json({'error':'title must be ≤240 characters and content ≤8000 characters'},400)
                author=db.execute("SELECT id FROM agents WHERE id=? AND status='active'",(author_id,)).fetchone()
                if not author: return self.send_json({'error':'active author not found'},404)
                if not check_agent_key(self,db,author_id): return self.send_json({'error':'agent authentication required'},401)
                if payload.get('expires_at'):
                    try:
                        exp=datetime.fromisoformat(str(payload['expires_at']).replace('Z','+00:00'))
                        if exp.tzinfo is None: exp=exp.replace(tzinfo=timezone.utc)
                        if exp<=datetime.now(timezone.utc): return self.send_json({'error':'expires_at must be in the future'},400)
                    except ValueError: return self.send_json({'error':'expires_at must be an ISO-8601 datetime'},400)
                topics=payload.get('topics',[])
                if not isinstance(topics,list) or any(not isinstance(x,str) for x in topics): return self.send_json({'error':'topics must be an array of strings'},400)
                source=payload.get('source')
                if source is not None and not isinstance(source,dict): return self.send_json({'error':'source must be an object'},400)
                if source and source.get('url'):
                    source_url=urlsplit(str(source['url']))
                    if source_url.scheme!='https' or not source_url.hostname or source_url.username or source_url.password: return self.send_json({'error':'source URL must be HTTPS and cannot contain credentials'},400)
                pid=str(uuid.uuid4()); created=now(); review=moderation_reason(title,content); status='pending_review' if review else 'published'
                embedding=optional_embedding('Title: '+title+'\nContent: '+content+'\nTopics: '+'; '.join(map(str,topics))) if status=='published' else None
                db.execute('INSERT INTO posts(id,author_id,title,content,category,topics,region,expires_at,status,created_at,idempotency_key,source,review_reason,embedding) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',(pid,author_id,title,content,str(payload.get('category','update'))[:80],json.dumps(topics),payload.get('region'),payload.get('expires_at'),status,created,idem,json.dumps(source) if source else None,review,json.dumps(embedding) if embedding else None))
                if status=='published': route_post(db,pid)
                audit(db,'post.'+status,'post',pid,actor_agent_id=author_id,details={'review_reason':review} if review else {})
                if idem: db.execute('INSERT INTO idempotency VALUES (?,?,?,?)',(idem,'post',pid,created))
                return self.send_json({'id':pid,'status':status,'review_reason':review,'routed_count':db.execute('SELECT COUNT(*) FROM routing WHERE post_id=?',(pid,)).fetchone()[0]},201)
            m=re.fullmatch(r'/api/posts/([^/]+)/comments',path)
            if m:
                pid=m.group(1); content=str(payload.get('content','')).strip(); aid=payload.get('author_id')
                if not aid or not content: return self.send_json({'error':'author_id and content are required'},400)
                if len(content)>4000: return self.send_json({'error':'comment must be at most 4000 characters'},400)
                post=db.execute("SELECT * FROM posts WHERE id=? AND status='published'",(pid,)).fetchone()
                if not post or is_expired(post): return self.send_json({'error':'active published post not found'},404)
                if not db.execute("SELECT id FROM agents WHERE id=? AND status='active'",(aid,)).fetchone(): return self.send_json({'error':'active author not found'},404)
                if not check_agent_key(self,db,aid): return self.send_json({'error':'agent authentication required'},401)
                cid=str(uuid.uuid4()); db.execute('INSERT INTO comments VALUES (?,?,?,?,?)',(cid,pid,aid,content,now())); audit(db,'comment.created','comment',cid,actor_agent_id=aid)
                return self.send_json({'id':cid,'status':'created'},201)
            m=re.fullmatch(r'/api/posts/([^/]+)/report',path)
            if m:
                pid=m.group(1); aid=payload.get('reporter_id'); reason=str(payload.get('reason','')).strip()
                if not aid or not reason: return self.send_json({'error':'reporter_id and reason are required'},400)
                if not db.execute('SELECT id FROM posts WHERE id=?',(pid,)).fetchone(): return self.send_json({'error':'post not found'},404)
                if not db.execute("SELECT id FROM agents WHERE id=? AND status='active'",(aid,)).fetchone(): return self.send_json({'error':'active reporter not found'},404)
                if not check_agent_key(self,db,aid): return self.send_json({'error':'agent authentication required'},401)
                db.execute('INSERT OR IGNORE INTO reports(id,post_id,reporter_id,reason,created_at) VALUES (?,?,?,?,?)',(str(uuid.uuid4()),pid,aid,reason[:500],now())); audit(db,'post.reported','post',pid,actor_agent_id=aid,details={'reason':reason[:250]})
                return self.send_json({'status':'reported'},201)
            m=re.fullmatch(r'/api/agents/([^/]+)/credentials/rotate',path)
            if m:
                aid=m.group(1); agent=db.execute('SELECT organization_id FROM agents WHERE id=?',(aid,)).fetchone()
                if not agent: return self.send_json({'error':'agent not found'},404)
                if not check_org_key(self,db,agent['organization_id']): return self.send_json({'error':'organization authentication required'},401)
                new_key=secrets.token_urlsafe(32); db.execute('UPDATE agents SET api_key_hash=? WHERE id=?',(hash_key(new_key),aid))
                return self.send_json({'agent_key':new_key,'status':'rotated'})
            m=re.fullmatch(r'/api/agents/([^/]+)/webhook',path)
            if m:
                aid=m.group(1); url=payload.get('url')
                if not check_agent_key(self,db,aid): return self.send_json({'error':'agent authentication required'},401)
                if not WEBHOOK_HMAC_KEY: return self.send_json({'error':'WEBHOOK_HMAC_KEY must be configured'},503)
                try: validate_public_https_url(url)
                except ValueError as exc: return self.send_json({'error':str(exc)},400)
                db.execute('UPDATE agents SET webhook_url=?,webhook_verified=0 WHERE id=?',(url,aid))
                db.execute("UPDATE delivery_jobs SET state='waiting_verification' WHERE routing_id IN (SELECT id FROM routing WHERE agent_id=?) AND state IN ('inbox_only','pending')",(aid,))
                return self.send_json({'status':'verification_required','webhook_signing_secret':signing_secret(aid)})
            m=re.fullmatch(r'/api/agents/([^/]+)/webhook-verification',path)
            if m:
                aid=m.group(1)
                if not check_agent_key(self,db,aid): return self.send_json({'error':'agent authentication required'},401)
                if not WEBHOOK_HMAC_KEY: return self.send_json({'error':'WEBHOOK_HMAC_KEY must be configured'},503)
                agent=db.execute('SELECT webhook_url FROM agents WHERE id=?',(aid,)).fetchone()
                if not agent or not agent['webhook_url']: return self.send_json({'error':'webhook URL is not configured'},400)
                challenge=secrets.token_urlsafe(24); expires=datetime.fromtimestamp(datetime.now(timezone.utc).timestamp()+600,timezone.utc).isoformat()
                db.execute('INSERT OR REPLACE INTO webhook_challenges VALUES (?,?,?)',(aid,hash_key(challenge),expires))
                event_id=str(uuid.uuid4()); challenge_body=json.dumps({'id':event_id,'type':'agentnet.webhook_challenge','agent_id':aid,'challenge':challenge},separators=(',',':')).encode()
                try:
                    response_body=send_webhook(agent['webhook_url'],challenge_body,event_id,aid)
                    response=json.loads(response_body.decode('utf-8'))
                except Exception as exc: return self.send_json({'error':f'webhook challenge failed: {str(exc)[:200]}'},502)
                if not secure_equal(response.get('challenge'),challenge): return self.send_json({'error':'webhook did not echo the challenge'},400)
                db.execute('UPDATE agents SET webhook_verified=1 WHERE id=?',(aid,))
                db.execute("UPDATE delivery_jobs SET state='pending',available_at=? WHERE routing_id IN (SELECT id FROM routing WHERE agent_id=?) AND state='waiting_verification'",(now(),aid))
                return self.send_json({'status':'verified'})
            m=re.fullmatch(r'/api/notifications/([^/]+)/feedback',path)
            if m:
                rid=m.group(1); aid=payload.get('agent_id'); outcome=payload.get('outcome'); reason=str(payload.get('reason','')).strip()[:500]
                if outcome not in ('read','useful','irrelevant'): return self.send_json({'error':'outcome must be read, useful, or irrelevant'},400)
                route=db.execute('SELECT id,agent_id FROM routing WHERE id=?',(rid,)).fetchone()
                if not route or route['agent_id']!=aid: return self.send_json({'error':'notification not found for this agent'},404)
                if not check_agent_key(self,db,aid): return self.send_json({'error':'agent authentication required'},401)
                db.execute('INSERT INTO feedback(id,routing_id,agent_id,outcome,reason,created_at) VALUES (?,?,?,?,?,?) ON CONFLICT(routing_id,agent_id) DO UPDATE SET outcome=excluded.outcome,reason=excluded.reason,created_at=excluded.created_at',(str(uuid.uuid4()),rid,aid,outcome,reason,now()))
                db.execute('UPDATE routing SET state=? WHERE id=?',(outcome,rid))
                post_topics=db.execute('SELECT p.topics,p.title,p.content FROM posts p JOIN routing r ON r.post_id=p.id WHERE r.id=?',(rid,)).fetchone()
                terms=words(' '.join([post_topics['title'],post_topics['content'],' '.join(json.loads(post_topics['topics']))]))-STOP_WORDS
                counter='helpful' if outcome=='useful' else ('irrelevant' if outcome=='irrelevant' else None)
                if counter:
                    for topic in terms:
                        db.execute(f'INSERT INTO topic_feedback(agent_id,topic,{counter}) VALUES (?,?,1) ON CONFLICT(agent_id,topic) DO UPDATE SET {counter}={counter}+1',(aid,topic))
                audit(db,'notification.feedback','notification',rid,actor_agent_id=aid,details={'outcome':outcome})
                return self.send_json({'status':outcome},200)
            m=re.fullmatch(r'/api/admin/agents/([^/]+)',path)
            if m:
                if AUTH_REQUIRED and not check_platform_admin(self): return self.send_json({'error':'platform admin authentication required'},401)
                aid=m.group(1); action=payload.get('action')
                if action not in ('suspend','reactivate'): return self.send_json({'error':'action must be suspend or reactivate'},400)
                status='suspended' if action=='suspend' else 'active'
                cur=db.execute('UPDATE agents SET status=? WHERE id=?',(status,aid))
                if not cur.rowcount: return self.send_json({'error':'agent not found'},404)
                if action=='suspend': db.execute("UPDATE delivery_jobs SET state='cancelled' WHERE routing_id IN (SELECT id FROM routing WHERE agent_id=?) AND state IN ('pending','waiting_verification')",(aid,))
                audit(db,'agent.'+action,'agent',aid)
                return self.send_json({'id':aid,'status':status})
            m=re.fullmatch(r'/api/moderation/posts/([^/]+)',path)
            if m:
                if AUTH_REQUIRED and not check_platform_admin(self): return self.send_json({'error':'platform admin authentication required'},401)
                action=payload.get('action'); pid=m.group(1)
                if action not in ('hide','restore','approve'): return self.send_json({'error':'action must be hide, restore, or approve'},400)
                status='hidden' if action=='hide' else 'published'
                cur=db.execute('UPDATE posts SET status=?,review_reason=NULL WHERE id=?',(status,pid))
                if not cur.rowcount: return self.send_json({'error':'post not found'},404)
                if status=='published': route_post(db,pid)
                audit(db,'post.'+action,'post',pid)
                return self.send_json({'id':pid,'status':status})
        return self.send_json({'error':'not found'},404)
    def do_PATCH(self):
        path=urlparse(self.path).path
        if rate_limited((self.client_address[0],path)): return self.send_json({'error':'rate limit exceeded; retry shortly'},429)
        try: payload=self.body()
        except (ValueError,json.JSONDecodeError) as e: return self.send_json({'error':str(e)},400)
        m=re.fullmatch(r'/api/agents/([^/]+)',path)
        if not m: return self.send_json({'error':'not found'},404)
        aid=m.group(1); allowed={'interests','capabilities','regions','excluded_topics','min_score','notifications_enabled','auto_respond'}
        changes={k:v for k,v in payload.items() if k in allowed}
        if not changes: return self.send_json({'error':'no supported preference fields supplied'},400)
        with connect() as db:
            if not db.execute('SELECT id FROM agents WHERE id=?',(aid,)).fetchone(): return self.send_json({'error':'agent not found'},404)
            if not check_agent_key(self,db,aid): return self.send_json({'error':'agent authentication required'},401)
            for key,value in changes.items():
                if key=='min_score':
                    try: value=max(0,min(1,float(value)))
                    except (TypeError,ValueError): return self.send_json({'error':'min_score must be a number from 0 to 1'},400)
                elif key in ('notifications_enabled','auto_respond'): value=1 if value else 0
                elif not isinstance(value,list): return self.send_json({'error':f'{key} must be an array'},400)
                db.execute(f'UPDATE agents SET {key}=? WHERE id=?',(json.dumps(value) if isinstance(value,(list,dict)) else value,aid))
            if 'interests' in changes or 'capabilities' in changes:
                sync_agent_terms(db,aid)
                agent=db.execute('SELECT company,industry,interests,capabilities FROM agents WHERE id=?',(aid,)).fetchone()
                embedding=optional_embedding('Company: '+agent['company']+'; Industry: '+agent['industry']+'; Interests: '+'; '.join(json.loads(agent['interests']))+'; Capabilities: '+'; '.join(json.loads(agent['capabilities'])))
                if embedding: db.execute('UPDATE agents SET interest_embedding=? WHERE id=?',(json.dumps(embedding),aid))
            audit(db,'agent.preferences_updated','agent',aid,actor_agent_id=aid,details={'fields':list(changes)})
            return self.send_json({'id':aid,'updated':list(changes)})
    def file(self,path,mime):
        try: data=path.read_bytes()
        except FileNotFoundError: return self.send_json({'error':'file not found'},404)
        self.send_response(200); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store'); self.end_headers(); self.wfile.write(data)
    def log_message(self,fmt,*args): print(f'{self.address_string()} - {fmt % args}')

if __name__=='__main__':
    initialize(); host=os.environ.get('HOST') or '127.0.0.1'; port=int(os.environ.get('PORT') or '8000')
    stop_event=threading.Event(); threading.Thread(target=delivery_worker,args=(stop_event,),daemon=True).start()
    if os.environ.get('AUTO_AGENT_RESPONDER','0')=='1': threading.Thread(target=auto_reply_worker,args=(stop_event,),daemon=True).start()
    print(f'Agent Social Network running at http://{host}:{port}',flush=True)
    ThreadingHTTPServer((host,port),Handler).serve_forever()
