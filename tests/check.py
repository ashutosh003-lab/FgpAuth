"""Local integration test. Creates a unique test account. Requires requests, cbor2 and cryptography."""
import secrets, hashlib, json, base64, requests, cbor2
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
origin='http://localhost:8080'
base=origin+'/FgpAuth/'
s=requests.Session()
s.headers.update({'Origin':origin,'X-FgpAuth':'1'})
email=secrets.token_hex(8)+'@example.com'
password=secrets.token_hex(16)
def post(path,data,status=200):
    r=s.post(base+'api/'+path,**({'json':data} if path.endswith('finish') else {'data':data}))
    print(path,r.status_code)
    assert r.status_code==status,r.text[:250]
    return r.json()
def enc(b):
    return base64.urlsafe_b64encode(b).decode().rstrip('=')
assert s.get(base+'Welcome.jsp').url.endswith('Login.jsp')
assert s.get(base+'Signup.jsp').status_code==200
fields=dict(email=email,password=password)
post('signup',dict(name='Test',**fields))
post('signup',dict(name='Test',**fields),409)
post('password',dict(email=email,password='wrong'),401)
post('password',fields)
assert email in s.get(base+'Welcome.jsp').text
post('register/start',{'password':'wrong'},401)
opts=post('register/start',fields)['publicKey']
assert opts['authenticatorSelection']['userVerification']=='required'
handle=opts['user']['id']
key=ec.generate_private_key(ec.SECP256R1())
pub=key.public_key().public_numbers()
cose=cbor2.dumps({1:2,3:-7,-1:1,-2:pub.x.to_bytes(32,'big'),-3:pub.y.to_bytes(32,'big')})
cred=secrets.token_bytes(32)
def sha(b):return hashlib.sha256(b).digest()
def client(op,opts):return json.dumps(dict(type='webauthn.'+op,challenge=opts['challenge'],origin=origin)).encode()
def packet(response):return dict(id=enc(cred),rawId=enc(cred),type='public-key',clientExtensionResults={},response=response)
rp=sha(b'localhost')
auth=rp+bytes([69])+bytes(20)+len(cred).to_bytes(2,'big')+cred+cose
att=cbor2.dumps(dict(fmt='none',attStmt={},authData=auth))
post('register/finish',packet(dict(clientDataJSON=enc(client('create',opts)),attestationObject=enc(att))))
post('logout',{})
assert s.get(base+'Welcome.jsp').url.endswith('Login.jsp')
for count,flag,expected in [(1,1,400),(1,5,200),(1,5,400),(2,5,200)]:
    opts=post('login/start',dict(email=email))['publicKey']
    assert opts['userVerification']=='required'
    assert opts['allowCredentials'][0]['id']==enc(cred)
    data=client('get',opts)
    auth=rp+bytes([flag])+count.to_bytes(4,'big')
    sig=key.sign(auth+sha(data),ec.ECDSA(hashes.SHA256()))
    packet1=packet(dict(clientDataJSON=enc(data),signature=enc(sig),authenticatorData=enc(auth),userHandle=handle))
    post('login/finish',packet1,expected)
    post('login/finish',packet1,400)
    assert (email in s.get(base+'Welcome.jsp').text)==(expected==200)
    if expected==200:post('logout',{})
print('PASS')
