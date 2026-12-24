"""Offline owner verifier creation. Never pass the password on the command line."""
import getpass,hashlib,hmac,os,secrets,sys,re
from pathlib import Path

def derive(value,salt):
    return hashlib.scrypt(value.encode('utf-8'),salt=salt,n=131072,r=8,p=1,
                          maxmem=256*1024*1024,dklen=32)

def create(path,value):
    if not 16<=len(value)<=256 or value.isspace():
        raise ValueError('Choose a unique passphrase of 16 to 256 characters')
    salt=secrets.token_bytes(16)
    encoded='scrypt-17-8-1:'+salt.hex()+':'+derive(value,salt).hex()
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as f:
        f.write(encoded+'\n')

def verifier(path):
    path=Path(path)
    if not path.is_absolute() or not path.is_file() or path.stat().st_size>200:
        raise ValueError('Provide an absolute verifier file path')
    value=path.read_text(encoding='ascii').strip()
    return verifier_value(value)

def verifier_value(value):
    match=re.fullmatch(r'scrypt-17-8-1:([0-9a-f]{32}):([0-9a-f]{64})',value)
    if not match:raise ValueError('Invalid owner verifier')
    salt,expected=map(bytes.fromhex,match.groups())
    def verify(candidate):
        return (isinstance(candidate,str) and 1<=len(candidate)<=256 and
                hmac.compare_digest(derive(candidate,salt),expected))
    return verify

if __name__=='__main__':
    if len(sys.argv)!=2 or not sys.stdin.isatty():
        sys.exit('Use an interactive terminal: python password.py /private/location/owner.hash')
    value=getpass.getpass('New owner passphrase: ')
    if value!=getpass.getpass('Repeat: '):sys.exit('Passphrases differ')
    create(sys.argv[1],value)
    print('Created private verifier. Keep it outside the source tree.')
