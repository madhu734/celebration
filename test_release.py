"""Offline checks of the actual HTTP handler. No network or live data."""
import asyncio, os, secrets, json, hashlib, base64, sys
from pathlib import Path
from unittest.mock import patch
from aiohttp.test_utils import make_mocked_request
from aiohttp import web
from password import derive
from app import build, COOKIE

async def verify():
    origin='https://example.invalid'
    password=secrets.token_urlsafe(24)
    salt=secrets.token_bytes(16)
    verifier='scrypt-17-8-1:'+salt.hex()+':'+derive(password,salt).hex()
    config=dict(JOCHONA_DB=':memory:',JOCHONA_VAULT_DB=':memory:',JOCHONA_STORE='sqlite',
                JOCHONA_MODE='staging',JOCHONA_ORIGIN=origin,JOCHONA_OWNER_HASH=verifier)
    if 'server' in sys.modules: raise RuntimeError('Use a fresh test process')
    with patch.dict(os.environ,config,clear=True):
        app=build()
        app.freeze()
        await app.startup()
        try:
            async def request(path,body=None,**extra):
                headers={'Host':'example.invalid','Origin':origin,'X-Forwarded-Proto':'https',
                         'Content-Type':'application/json','X-Jochona':'5',**extra}
                raw=json.dumps(body).encode() if body is not None else b''
                if raw:headers['Content-Length']=str(len(raw))
                req=make_mocked_request('POST' if raw else 'GET',path,headers=headers,app=app,loop=asyncio.get_running_loop())
                req._read_bytes=raw
                match=await app.router.resolve(req)
                return await match.handler(req)
            async def post(path,payload,code=200,**headers):
                res=await request('/api/'+path,payload,**headers)
                assert res.status==code,(path,res.status,code)
                return json.loads(res.body)
            assert (await request('/healthz',Host='localhost')).status==200
            assert (await request('/',Host='other.invalid')).status==403
            assert (await request('/?test')).status==404
            home=await request('/')
            assert home.status==200 and b'Owner studio' in home.body
            assert (await request('/studio')).body==home.body
            digest=base64.b64encode(hashlib.sha256(home.body.split(b'<script>')[1].split(b'</script>')[0]).digest()).decode()
            assert digest in home.headers['Content-Security-Policy']
            await post('save',{},401)
            await post('login',{'password':password},403,Origin='https://other.invalid')
            login=await request('/api/login',{'password':password})
            assert login.status==200
            cookie=login.cookies[COOKIE]
            assert cookie['secure'] and cookie['httponly'] and cookie['samesite']=='Strict'
            auth={'Cookie':COOKIE+'='+cookie.value}
            await post('save',{},403,**auth)
            auth['X-CSRF-Token']=json.loads(login.body)['csrf']
            card=dict(name='Test',by='Sender',note='Demo',date='2030-01-01',time='17:00',venue='Hall',
                      plan='Dinner',moments='One\nTwo\nThree',audio='',photos=[],palette='wine',wish='Enjoy')
            pair=await post('save',dict(type=0,en=True,card=card,question='',secret=''),**auth)
            owner,guest=pair['owner'],pair['guest']
            await post('owner',dict(owner=owner),401)
            await post('owner',dict(owner=guest),403,**auth)
            await post('view',dict(id=owner,answer=''),403)
            guestdata=dict(id=guest,answer='')
            assert (await post('view',guestdata))['card']['name']=='Test'
            await post('reply',dict(**guestdata,data=dict(guest='Friend',message='Hello',answer='note')))
            assert len((await post('owner',dict(owner=owner),**auth))['replies'])==1
            for rev,action in enumerate(('archive','restore','revoke')):
                await post('manage',dict(owner=owner,revision=rev,action=action),**auth)
                code=200 if action=='restore' else 403
                await post('view',guestdata,code)
                await post('owner',dict(owner=owner,resend=guest),code,**auth)
            await post('logout',{},**auth)
            await post('owner',dict(owner=owner),401,**auth)
            print('Public home, CSP, host, origin, auth, CSRF, guest, reply, link state and logout passed')
        finally:
            await app.cleanup()
if __name__=='__main__':
    asyncio.run(verify())
