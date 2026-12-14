import base64, unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from configure_public_key import canonical_public_key
def pub(k): return base64.b64encode(k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
class PublicKeyConfigTest(unittest.TestCase):
    def test_blank(self): self.assertEqual(canonical_public_key('  '),'')
    def test_valid(self):
        encoded=pub(ed25519.Ed25519PrivateKey.generate().public_key())
        self.assertEqual(canonical_public_key(' '+encoded+'\n'),encoded)
    def test_invalid_base64(self):
        with self.assertRaises(ValueError): canonical_public_key('!')
    def test_invalid_der(self):
        with self.assertRaises(ValueError): canonical_public_key('YWJj')
    def test_wrong_algorithm(self):
        with self.assertRaises(ValueError): canonical_public_key(pub(ec.generate_private_key(ec.SECP256R1()).public_key()))
    def test_private_key_rejected(self):
        key=ed25519.Ed25519PrivateKey.generate()
        encoded=base64.b64encode(key.private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())).decode()
        with self.assertRaises(ValueError): canonical_public_key(encoded)
if __name__=='__main__': unittest.main(verbosity=2)
