"""Storage adapters for immutable Jochona snapshots. No admin credentials here."""
import json, os, re, sqlite3, time
from urllib.parse import urlsplit, urlencode
from urllib.request import Request, HTTPRedirectHandler, build_opener, ProxyHandler
from urllib.error import HTTPError

AUTH = 'jochona_v2_services'
CARDS = 'jochona_v2_cards'
REPLIES = 'jochona_v2_replies'
BASE = '/api/collections/'

class StopRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None

class RemoteError(Exception):
    def __init__(self, status, path):
        super().__init__(f'PocketBase {status} at {path.split("?")[0]}')
        self.status = status

class Client:
    def __init__(self, url):
        u = urlsplit(url)
        if not u.hostname or u.username or u.password or u.path not in ('','/') or u.query or u.fragment:
            raise ValueError('Provide just the PocketBase origin')
        if u.scheme!='https' and not (u.scheme=='http' and u.hostname=='127.0.0.1'):
            raise ValueError('HTTPS required except for loopback')
        self.url=url.rstrip('/')
        self.token=''
        flag=os.getenv('JOCHONA_PB_USE_ENV_PROXY','0')
        if flag not in ('0','1'):
            raise ValueError('Proxy flag must be 0 or 1')
        # Never send loopback credentials or content to a proxy.
        proxy=ProxyHandler() if flag=='1' and u.scheme=='https' and u.hostname not in ('127.0.0.1','localhost','::1') else ProxyHandler({})
        self.http=build_opener(proxy,StopRedirect())

    def call(self, path, body=None):
        headers={'Content-Type':'application/json'}
        if self.token:
            headers['Authorization']=self.token
        req=Request(self.url+path, None if body is None else json.dumps(body,ensure_ascii=False).encode(), headers)
        try:
            with self.http.open(req,timeout=12) as resp:
                return json.load(resp)
        except HTTPError as e:
            raise RemoteError(e.code,path) from None

    def login(self, collection, identity, password):
        self.token=''
        result=self.call(BASE+collection+'/auth-with-password',dict(identity=identity,password=password))
        record=result['record']
        if record['collectionName']!=collection or not re.fullmatch('[a-z0-9]{15}',record['id']):
            raise RuntimeError('Unexpected identity')
        self.token=result['token']
        return record['id']

class Pocket:
    name='PocketBase'
    def __init__(self):
        self.client=Client(os.environ['JOCHONA_PB_URL'])
        self.identity=os.environ['JOCHONA_PB_EMAIL']
        self.password=os.environ['JOCHONA_PB_PASSWORD']
        self.connect()

    def connect(self):
        self.actor=self.client.login(AUTH,self.identity,self.password)
        self.refresh=time.monotonic()+600

    def record(self,table,query='',body=None):
        if time.monotonic()>=self.refresh:
            self.connect()
        path=BASE+table+'/records'+query
        if body is not None:
            body=dict(body,actor=self.actor)
        return self.client.call(path,body)

    def save(self,row):
        self.record(CARDS,body=row)

    def get(self,field,value):
        if field not in ('guestkey','ownerkey') or not re.fullmatch('[a-f0-9]{64}',value):
            raise ValueError
        query=urlencode(dict(filter=f'{field}="{value}"',perPage=1))
        rows=self.record(CARDS,'?'+query)['items']
        if not rows:
            raise ValueError
        return rows[0]

    def reply(self,row,data):
        self.record(REPLIES,body=dict(cardref=row['id'],payload=data))

    def replies(self,row):
        page=1
        while True:
            query=urlencode(dict(filter='cardref="'+row['id']+'"',sort='-stamp,id',page=page,perPage=100))
            result=self.record(REPLIES,'?'+query)
            yield from (item['payload'] for item in result['items'])
            if page>=result['totalPages']:
                return
            page+=1

class Local:
    name='SQLite'
    def __init__(self,filename):
        self.db=sqlite3.connect(filename)
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS jochona_cards(
            guestkey TEXT PRIMARY KEY, ownerkey TEXT UNIQUE, body TEXT);
        CREATE TABLE IF NOT EXISTS jochona_replies(
            guestkey TEXT, body TEXT);
        """)
    def save(self,row):
        with self.db:
            self.db.execute('INSERT INTO jochona_cards VALUES(?,?,?)',
                            (row['guestkey'],row['ownerkey'],json.dumps(row)))
    def get(self,field,value):
        if field not in ('guestkey','ownerkey'):
            raise ValueError
        item=self.db.execute('SELECT body FROM jochona_cards WHERE '+field+'=?',(value,)).fetchone()
        if not item:
            raise ValueError
        return json.loads(item[0])
    def reply(self,row,data):
        with self.db:
            self.db.execute('INSERT INTO jochona_replies VALUES(?,?)',(row['guestkey'],json.dumps(data)))
    def replies(self,row):
        for item in self.db.execute('SELECT body FROM jochona_replies WHERE guestkey=? ORDER BY rowid DESC',(row['guestkey'],)):
            yield json.loads(item[0])
