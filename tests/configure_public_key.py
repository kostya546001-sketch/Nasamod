import base64, os, pathlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
def canonical_public_key(value):
    value=value.strip()
    if not value: return ''
    key=serialization.load_der_public_key(base64.b64decode(value,validate=True))
    if not isinstance(key,Ed25519PublicKey): raise ValueError('Expected an Ed25519 public key')
    return base64.b64encode(key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode('ascii')
def main():
    root=pathlib.Path(__file__).resolve().parents[1]
    value=canonical_public_key(os.environ.get('LICENSE_PUBLIC_KEY',''))
    (root/'app/src/main/assets/public.b64').write_text(value+'\n' if value else '',encoding='ascii')
if __name__=='__main__': main()
