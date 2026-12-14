import base64, pathlib, subprocess, sys, tempfile, os
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"issuer"))
from license_tool import issue, b64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
root=pathlib.Path(__file__).resolve().parents[1]
key=Ed25519PrivateKey.generate(); other=Ed25519PrivateKey.generate()
def pub(k): return base64.b64encode(k.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
d='12'*32; otherd='ab'*32; token=issue(key,d,100,200); permanent=issue(key,d,100,0)
p,s=token.split('.'); data=bytearray(base64.urlsafe_b64decode(p+'='*(-len(p)%4))); data[5]^=1
cases=[('valid',token,pub(key),d,150,'VALID'),('at issuance',token,pub(key),d,100,'VALID'),('expired boundary',token,pub(key),d,200,'EXPIRED'),('expired',token,pub(key),d,201,'EXPIRED'),('future',token,pub(key),d,99,'NOT_YET_VALID'),('wrong device',token,pub(key),otherd,150,'WRONG_DEVICE'),('wrong signing key',token,pub(other),d,150,'INVALID_SIGNATURE'),('modified payload',b64(data)+'.'+s,pub(key),d,150,'INVALID_SIGNATURE'),('permanent',permanent,pub(key),d,9999999999,'VALID'),('bad format','oops',pub(key),d,150,'MALFORMED'),('padded token',p+'=.'+s,pub(key),d,150,'MALFORMED'),('invalid public key',token,'broken',d,150,'CRYPTO_ERROR'),('bad device',token,pub(key),'abc',150,'MALFORMED')]
jar=os.environ.get('BC_JAR','/usr/share/java/bcprov.jar')
source=root/'app/src/main/java/org/example/offlinelicense/OfflineLicense.java'
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run(['javac','--release','8','-cp',jar,'-d',tmp,str(source)],check=True)
    for name,t,k,dev,now,expected in cases:
        result=subprocess.check_output(['java','-cp',tmp+os.pathsep+jar,'org.example.offlinelicense.OfflineLicense',t,k,dev,str(now)],text=True).strip()
        assert result==expected,(name,result,expected)
        print('PASS:',name)
print(f'{len(cases)}/{len(cases)} PASS')
