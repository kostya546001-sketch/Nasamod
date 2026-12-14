#!/usr/bin/env python3
"""Offline license issuer. Keep the private key off client devices."""
import argparse, base64, os, re, struct, time
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def b64(data): return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')
def make_payload(device, issued, expiry):
    if not re.fullmatch(r'[0-9a-f]{64}', device): raise ValueError('device must be a lowercase SHA-256 hex fingerprint')
    if not 0 <= issued < 2**63 or not 0 <= expiry < 2**63 or (expiry and expiry <= issued): raise ValueError('invalid timestamps')
    return b'LIC1' + bytes.fromhex(device) + struct.pack('>qq', issued, expiry)
def issue(private, device, issued, expiry):
    payload = make_payload(device, issued, expiry)
    return b64(payload) + '.' + b64(private.sign(payload))
def main():
    p = argparse.ArgumentParser(description=__doc__); subs = p.add_subparsers(dest='cmd', required=True)
    g = subs.add_parser('init'); g.add_argument('directory',type=Path)
    i = subs.add_parser('issue'); i.add_argument('--private',required=True,type=Path); i.add_argument('--device',required=True); t=i.add_mutually_exclusive_group(required=True); t.add_argument('--days',type=int); t.add_argument('--permanent',action='store_true')
    a=p.parse_args()
    if a.cmd=='init':
        a.directory.mkdir(parents=True,exist_ok=True)
        private=a.directory/'private.pem'; public=a.directory/'public.b64'
        if private.exists() or public.exists(): p.error('key files already exist; refusing to overwrite')
        key=Ed25519PrivateKey.generate()
        fd=os.open(private,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f: f.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        with public.open('x') as f: f.write(base64.b64encode(key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()+'\n')
        print('Generated keypair. Protect private.pem; distribute only public.b64.')
    else:
        if not a.permanent and a.days<=0: p.error('--days must be positive')
        key=serialization.load_pem_private_key(a.private.read_bytes(),password=None)
        if not isinstance(key,Ed25519PrivateKey): p.error('expected Ed25519 private key')
        now=int(time.time()); print(issue(key,a.device,now,0 if a.permanent else now+a.days*86400))
if __name__=='__main__': main()
