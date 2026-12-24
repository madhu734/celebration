"""Celebration behind a trusted HTTPS reverse proxy."""
import asyncio,base64,hashlib,hmac,json,logging,os,re,secrets,time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit
from aiohttp import web
from password import verifier_value

COOKIE='__Host-jochona'
OWNER={'/api/save','/api/owner','/api/duplicate','/api/manage','/api/book','/api/book-save','/api/logout'}
GUEST={'/api/view','/api/reply'}
ROOT=Path(__file__).resolve().parent

def origin_config(value):
    url=urlsplit(value)
    if (not re.fullmatch(r'https://[a-z0-9.-]+(?::[0-9]{1,5})?',value)
        or not url.hostname or any(not re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',x)
                                  for x in url.hostname.split('.'))
        or url.port in (443,0)):
        raise ValueError('Set an exact HTTPS origin without a trailing slash or default port')
    return url.netloc

class Sessions:
    def __init__(self,ttl,clock=time.monotonic):
        self.ttl=ttl
        self.clock=clock
        self.clear()

    def clear(self):
        self.digest=None
        self.csrf=None
        self.until=0
        self.idle=0

    def issue(self):
        token=secrets.token_urlsafe(32)
        self.digest=hashlib.sha256(token.encode()).digest()
        self.csrf=secrets.token_urlsafe(32)
        self.until=self.clock()+self.ttl
        self.idle=self.clock()+min(900,self.ttl)
        return token

    def valid(self,token):
        if self.clock()>=min(self.until,self.idle):
            self.clear()
            return False
        return bool(self.digest and re.fullmatch('[a-zA-Z0-9_-]{43}',token)
                    and hmac.compare_digest(hashlib.sha256(token.encode()).digest(),self.digest))

class Limits:
    def __init__(self):
        self.windows={k:deque() for k in ('login','owner','guest','status','total')}

    def allow(self,key,maximum):
        q=self.windows[key]
        now=time.monotonic()
        while q and q[0]<=now-60:q.popleft()
        if len(q)>=maximum:return False
        q.append(now)
        return True

def unique(items):
    result={}
    for k,v in items:
        if k in result:raise ValueError
        result[k]=v
    return result

def once(request,name,value):
    return request.headers.getall(name,[])==[value]

def build():
    if os.environ.get('JOCHONA_MODE')!='staging':
        raise RuntimeError('Explicit staging mode required')
    origin=os.environ['JOCHONA_ORIGIN']
    authority=origin_config(origin)
    check=verifier_value(os.environ['JOCHONA_OWNER_HASH'].strip())
    ttl=int(os.getenv('JOCHONA_SESSION_SECONDS','3600'))
    if not 60<=ttl<=28800:raise ValueError('Session seconds must be 60..28800')
    sessions=Sessions(ttl)
    limits=Limits()
    workers=ThreadPoolExecutor(max_workers=1)
    # All sync storage work (including SQLite initialization) stays on one thread.
    backend=workers.submit(__import__,'server').result()
    html=(ROOT/'public/index.html').read_bytes()
    release=(ROOT/'VERSION').read_text().strip()
    script=html.split(b'<script>',1)[1].split(b'</script>',1)[0].replace(b'\r\n',b'\n')
    digest=base64.b64encode(hashlib.sha256(script).digest()).decode()
    headers={'Cache-Control':'private, no-store','Referrer-Policy':'no-referrer',
        'Strict-Transport-Security':'max-age=86400','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY',
        'Permissions-Policy':'camera=(), geolocation=(), microphone=(self)',
        'Cross-Origin-Resource-Policy':'same-origin',
        'Content-Security-Policy':"default-src 'none'; script-src 'sha256-"+digest+"'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"}
    lock=asyncio.Lock()
    active=0
    def reply(code=200,data=None):
        response=web.json_response(data if data is not None else {'ok':code==200},status=code,headers=headers)
        if code==429:response.headers['Retry-After']='60'
        return response

    async def route(req):
        nonlocal active
        if req.method=='GET' and req.raw_path=='/healthz':
            return reply(200,{'ok':True,'release':release})
        if not once(req,'Host',authority) or not once(req,'X-Forwarded-Proto','https'):
            return reply(403)
        if not limits.allow('total',240):return reply(429)
        path=req.raw_path
        if req.method=='GET' and path in ('/','/studio'):
            return web.Response(body=html,content_type='text/html',charset='utf-8',headers=headers)
        if req.method!='POST' or path not in OWNER|GUEST|{'/api/login','/api/status'}:
            return reply(404)
        if (not once(req,'Origin',origin) or not once(req,'X-Jochona','5') or
            not once(req,'Content-Type','application/json') or
            req.headers.get('Sec-Fetch-Site','same-origin')!='same-origin' or
            'Content-Encoding' in req.headers or 'Transfer-Encoding' in req.headers):
            return reply(403)
        size=req.content_length
        if not size or size>({'/api/save':3500000,'/api/book-save':210000}.get(path,8192)):
            return reply(413)
        if active>=12:return reply(429)
        active+=1
        try:
            body=await asyncio.wait_for(req.read(),timeout=10)
            data=json.loads(body.decode(),object_pairs_hook=unique)
            if not isinstance(data,dict):return reply(400)
            token=req.cookies.get(COOKIE,'')
            async with lock:
                signed=sessions.valid(token)
                if path=='/api/status':
                    if not limits.allow('status',60):return reply(429)
                    status=dict(staging=True,signed=signed)
                    if signed:status.update(csrf=sessions.csrf,mode=backend.store.name)
                    return reply(200,status)
                loop=asyncio.get_running_loop()
                if path=='/api/login':
                    if not limits.allow('login',6):return reply(429)
                    if not await loop.run_in_executor(workers,check,data.get('password')):
                        return reply(401)
                    new=sessions.issue()
                    response=reply(200,dict(csrf=sessions.csrf,mode=backend.store.name))
                    response.set_cookie(COOKIE,new,secure=True,httponly=True,path='/',samesite='Strict',max_age=ttl)
                    return response
                if path in OWNER:
                    if not signed:return reply(401)
                    if not once(req,'X-CSRF-Token',sessions.csrf):return reply(403)
                    if path=='/api/logout':
                        sessions.clear()
                        response=reply()
                        response.set_cookie(COOKIE,'',max_age=0,secure=True,httponly=True,path='/',samesite='Strict')
                        return response
                    if not limits.allow('owner',90):return reply(429)
                    sessions.idle=time.monotonic()+min(ttl,900)
                elif not limits.allow('guest',90):return reply(429)
                result=await loop.run_in_executor(workers,backend.handle,path,data)
                return reply(200,result)
        except (asyncio.TimeoutError,web.HTTPRequestEntityTooLarge):
            return reply(413)
        except OverflowError:return reply(429)
        except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
            return reply(403)
        except Exception:return reply(503)
        finally:active-=1

    async def cleanup(app):
        sessions.clear()
        workers.shutdown(wait=True)
    app=web.Application(client_max_size=3500001,handler_args={'auto_decompress':False,'debug':False})
    app.router.add_route('*','/{tail:.*}',route)
    app.on_cleanup.append(cleanup)
    return app

if __name__=='__main__':
    # No access logs, request bodies, credentials, paths or client tracebacks.
    logging.disable(logging.CRITICAL)
    os.umask(0o077)
    if os.getenv('JOCHONA_STORE')!='pocketbase':
        raise SystemExit('PocketBase storage is required for the hosted app.')
    for key in ('JOCHONA_PB_URL','JOCHONA_PB_EMAIL','JOCHONA_PB_PASSWORD','JOCHONA_OWNER_HASH','JOCHONA_ORIGIN'):
        if not os.environ.get(key):
            raise SystemExit('Missing runtime setting '+key)
    if not os.environ['JOCHONA_PB_URL'].startswith('https://'):
        raise SystemExit('PocketBase must use HTTPS.')
    try:
        app=build()
    except Exception:
        raise SystemExit('Startup failed. Check runtime credentials, owner verifier and state volume.') from None
    web.run_app(app,host='0.0.0.0',port=4285,access_log=None,shutdown_timeout=5,print=None)
