"""Authenticated application services with separately configured persistence."""
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit
import sqlite3, base64, json, secrets, hashlib, hmac, os, time, re
from storage import Pocket, Local, RemoteError

ROOT=Path(__file__).resolve().parent
MODE=os.environ.get('JOCHONA_STORE','sqlite')
if MODE not in ('sqlite','pocketbase'):
    raise RuntimeError('Choose sqlite or pocketbase')
if os.environ.get('JOCHONA_ADMIN_EMAIL') or os.environ.get('JOCHONA_ADMIN_PASSWORD'):
    raise RuntimeError('Unset both provisioning variables before starting the studio')
store=Pocket() if MODE=='pocketbase' else Local(os.getenv('JOCHONA_DB',str(ROOT/'jochona-v5.sqlite')))
limits={}
# PocketBase stores invitations only. The optional encrypted index remains local.
vault=sqlite3.connect(os.getenv('JOCHONA_VAULT_DB',str(ROOT/'private-index.sqlite')))
vault.execute('CREATE TABLE IF NOT EXISTS books(k TEXT PRIMARY KEY, revision INTEGER, sealed TEXT)')

def books(path,data):
    cap('books',24)
    token=data['access']
    if not isinstance(token,str) or not re.fullmatch('[0-9a-f]{64}',token):raise ValueError
    k=hashlib.sha256(bytes.fromhex(token)).hexdigest()
    if path=='/api/book':
        row=vault.execute('SELECT revision,sealed FROM books WHERE k=?',(k,)).fetchone()
        if not row:raise ValueError
        return dict(revision=row[0],sealed=row[1])
    sealed=data['sealed']
    n=data['revision']
    if type(n)!=int or not 0<=n<100000000 or not isinstance(sealed,str) or not 40<=len(sealed)<=200000:raise ValueError
    base64.b64decode(sealed,validate=True)
    with vault:
        if n==0:
            cur=vault.execute('INSERT OR IGNORE INTO books VALUES(?,1,?)',(k,sealed))
        else:
            cur=vault.execute('UPDATE books SET sealed=?,revision=revision+1 WHERE k=? AND revision=?',(sealed,k,n))
        if cur.rowcount!=1:raise ValueError
    return dict(revision=n+1)


def cap(bucket,n):
    now=time.monotonic()
    if len(limits)>1024:
        for k in list(limits):
            if limits[k][-1]<now-60:
                limits.pop(k)
    if len(limits)>=1100 and bucket not in limits:raise OverflowError
    values=[t for t in limits.get(bucket,[]) if t>now-60]
    if len(values)>=n:raise OverflowError
    limits[bucket]=values+[now]

def key(token):
    if not re.fullmatch('[a-zA-Z0-9_-]{43}',token):
        raise ValueError
    return hashlib.sha256(b'jochona-v3:'+token.encode()).hexdigest()

def digest(salt,answer):
    return hashlib.scrypt(answer.strip().casefold().encode(),salt=salt.encode(),n=16384,r=8,p=1).hex()

def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')

def media(value):
    header,encoded=value.split(',',1)
    raw=base64.b64decode(encoded,validate=True)
    signatures={
        'image/jpeg':(b'\xff\xd8\xff',), 'image/png':(b'\x89PNG\r\n\x1a\n',),
        'image/webp':(b'RIFF',),'audio/wav':(b'RIFF',),'audio/webm':(b'\x1aE\xdf\xa3',),
        'audio/mpeg':(b'ID3',b'\xff\xfb',b'\xff\xf3',b'\xff\xf2')}
    kind=header[5:].split(';')[0]
    if not raw.startswith(signatures[kind]) or len(raw)<12:raise ValueError
    if kind=='image/webp' and raw[8:12]!=b'WEBP':raise ValueError
    if kind=='audio/wav' and raw[8:12]!=b'WAVE':raise ValueError
    if len(raw)>(1000000 if kind.startswith('audio/') else 240000):raise ValueError

def clean(card):
    allowed=('name','by','note','date','time','venue','plan','moments','audio','photos','palette','wish')
    c={k:card[k] for k in allowed}
    if not all(isinstance(v,str) and len(v)<=2000 for k,v in c.items() if k not in ('audio','photos')):
        raise ValueError
    if not c['name'].strip() or c['palette'] not in ('indigo','lagoon','wine'):
        raise ValueError
    datetime.strptime(c['date']+' '+c['time'],'%Y-%m-%d %H:%M')
    if not isinstance(c['photos'],list) or len(c['photos'])>5 or any(
        not re.fullmatch('data:image/(jpeg|png|webp);base64,[a-zA-Z0-9+/=]+',x) for x in c['photos']):
        raise ValueError
    if not isinstance(c['audio'],str) or (c['audio'] and not re.fullmatch('data:audio/(mpeg|wav|webm);base64,[a-zA-Z0-9+/=]+',c['audio'])):
        raise ValueError
    for item in c['photos']:media(item)
    if c['audio']:media(c['audio'])
    if len(c['moments'].splitlines())!=3 or not all(x.strip() for x in c['moments'].splitlines()):raise ValueError
    for k in ('venueAlt','planAlt','storyStyle','language'):
        value=card.get(k,'')
        if not isinstance(value,str) or len(value)>1600:raise ValueError
        if k=='storyStyle' and value not in ('','rain','moon'):raise ValueError
        if k in card:c[k]=value
    value=card.get('venueUrl','')
    if value:
        if not isinstance(value,str) or len(value)>1500 or not re.fullmatch(r'https://[a-zA-Z0-9][!-~]*',value) or chr(92) in value:
            raise ValueError
        url=urlsplit(value)
        if (url.scheme!='https' or url.username is not None or url.password is not None
                or url.port not in (None,443) or not url.hostname or '.' not in url.hostname):
            raise ValueError
        c['venueUrl']=value
    if 'minutes' in card:
        if not isinstance(card['minutes'],str) or not re.fullmatch('[0-9]{1,4}',card['minutes']) or not 1<=int(card['minutes'])<=1440:raise ValueError
        c['minutes']=card['minutes']
    return c

def history(row):
    # Only V3 owner actions can write control events. Reply fields are whitelisted.
    replies=[]
    status='active'
    revision=0
    for event in store.replies(row):
        if event.get('kind')!='control':
            replies.append(event)
            continue
        state=event['state']
        if state not in ('active','archived','revoked'):raise ValueError
        if state=='revoked':status=state
        if event['revision']>revision:
            revision=event['revision']
            if status!='revoked':status=state
        elif event['revision']==revision and state=='archived' and status!='revoked':
            status=state
    return status,revision,replies

def handle(path,data):
    if path in ('/api/book','/api/book-save'):return books(path,data)
    if path=='/api/status':
        return dict(mode=store.name)
    if path=='/api/save':
        cap('save',20)
        guest,owner=(secrets.token_urlsafe(32) for _ in range(2))
        q,s=data['question'].strip(),data['secret'].strip()
        if bool(q)!=bool(s) or len(q)>180 or len(s)>100:raise ValueError
        if type(data['type'])!=int or data['type'] not in range(5) or type(data['en'])!=bool:raise ValueError
        snapshot=dict(card=clean(data['card']),type=data['type'],en=data['en'])
        payload=dict(version=3,snapshot=snapshot,question=q,digest=digest(key(guest),s) if q else '',created=stamp())
        if len(json.dumps(payload,ensure_ascii=False).encode())>3400000:raise ValueError
        store.save(dict(guestkey=key(guest),ownerkey=key(owner),payload=payload))
        return dict(guest=guest,owner=owner)
    if path in ('/api/owner','/api/manage','/api/duplicate'):
        row=store.get('ownerkey',key(data['owner']))
        p=row['payload']
        if p.get('version')!=3:raise ValueError
        state,revision,replies=history(row)
        if path=='/api/owner' and 'resend' in data:
            if state!='active' or not hmac.compare_digest(row['guestkey'],key(data['resend'])):
                raise ValueError
            return dict(verified=True,locked=bool(p['question']))
        if path=='/api/duplicate':
            return p['snapshot']
        if path=='/api/manage':
            if type(data['revision'])!=int or data['revision']!=revision:raise ValueError
            action=data['action']
            allowed={'active':{'archive','revoke'},'archived':{'restore','revoke'},'revoked':set()}
            if action not in allowed[state]:raise ValueError
            state={'restore':'active','archive':'archived','revoke':'revoked'}[action]
            store.reply(row,dict(kind='control',revision=revision+1,state=state,created=stamp()))
            return dict(state=state)
        return dict(name=p['snapshot']['card']['name'],created=p['created'],mode=store.name,
                    locked=bool(p['question']),replies=replies,state=state,revision=revision)
    if path not in ('/api/view','/api/reply'):raise ValueError
    g=key(data['id'])
    row=store.get('guestkey',g)
    p=row['payload']
    if p.get('version')!=3 or history(row)[0]!='active':raise ValueError
    if not isinstance(data['answer'],str) or len(data['answer'])>100:raise ValueError
    if p['question']:
        if not data['answer'] and path=='/api/view':
            return dict(question=p['question'])
        cap('answer'+g,12)
        if not hmac.compare_digest(p['digest'],digest(g,data['answer'])):raise ValueError
    if path=='/api/view':return p['snapshot']
    cap('reply'+g,8)
    fields=data['data']
    reply={k:fields[k].strip()[:n] for k,n in [('guest',80),('answer',60),('message',350)]}
    if not reply['guest'] or reply['answer'] not in ('yes','no','note'):raise ValueError
    if reply['answer']=='note' and not reply['message']:raise ValueError
    store.reply(row,dict(reply,created=stamp()))
    return dict(ok=True)

