"""Client keys outside key files: a custom ClientSigner, a PKCS#11-style raw-ECDSA token,
and a caller-built ssl_context.

    python3 -m unittest test_mlbp_signers -v
"""
import ssl
import unittest

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature

import mindlabs_sdk as sdk
from test_mindlabs_sdk import MindLabsSdkTest


class FakeTokenKey:
    """A PKCS#11 private-key object: signs a digest with CKM_ECDSA, answers raw r||s."""

    def __init__(self, key):
        self._key, self.calls = key, []

    def sign(self, data, mechanism=None):
        self.calls.append((data, mechanism))
        r, s = decode_dss_signature(self._key.sign(data, ec.ECDSA(Prehashed(hashes.SHA256()))))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")


class CountingSigner(sdk.ClientSigner):
    def __init__(self, inner):
        self.inner, self.count = inner, 0

    def public_key(self):
        return self.inner.public_key()

    def sign(self, data):
        self.count += 1
        return self.inner.sign(data)


class SignerTest(MindLabsSdkTest):
    """Reuses the in-memory BP server; it verifies the ClientHello signature."""

    def _key(self):
        with open(self.key_file, "rb") as f:
            return serialization.load_pem_private_key(f.read(), None)

    def _client_context(self):
        ctx = ssl.create_default_context()
        ctx.load_cert_chain(self.cert_file, self.key_file)  # stands in for an HSM-backed context
        return ctx

    def test_pkcs11_signer_with_ssl_context_connects_without_key_file(self):
        token = FakeTokenKey(self._key())
        signer = sdk.Pkcs11Signer(token, self._key().public_key(), mechanism="CKM_ECDSA")
        mindlabs = self._sdk(key_file=None, signer=signer, ssl_context=self._client_context())
        unit = self._connect(mindlabs)
        self.assertEqual(unit.balance().data["balance"], "1234.00")
        unit.close()
        self.assertEqual(len(token.calls), 2)  # self-test + ClientHello
        self.assertTrue(all(len(d) == 32 and m == "CKM_ECDSA" for d, m in token.calls))

    def test_custom_signer_is_used_for_the_client_hello(self):
        signer = CountingSigner(sdk.KeySigner(self._key()))
        unit = self._connect(self._sdk(signer=signer))
        unit.close()
        self.assertEqual(signer.count, 2)

    def test_signer_for_another_key_is_refused(self):
        other = sdk.KeySigner(ec.generate_private_key(ec.SECP256R1()))
        with self.assertRaisesRegex(ValueError, "do not match"):
            self._sdk(signer=other)

        class Liar(sdk.ClientSigner):  # right public key, wrong signatures
            def public_key(_):
                return self._key().public_key()

            def sign(_, data):
                return other.sign(data)
        with self.assertRaisesRegex(ValueError, "do not match"):
            self._sdk(signer=Liar())

    def test_signer_needs_a_way_to_do_mtls(self):
        signer = sdk.KeySigner(self._key())
        with self.assertRaisesRegex(ValueError, "ssl_context"):
            self._sdk(key_file=None, signer=signer)
        with self.assertRaisesRegex(ValueError, "signer"):
            self._sdk(key_file=None, ssl_context=self._client_context())

    def test_ssl_context_must_verify_the_server(self):
        ctx = self._client_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with self.assertRaisesRegex(ValueError, "CERT_REQUIRED"):
            sdk.MlbpClient("https://bp.example.test", "sandbox", None, ssl_context=ctx)
        ok = self._client_context()
        sdk.MlbpClient("https://bp.example.test", "sandbox", None, ssl_context=ok)
        self.assertEqual(ok.minimum_version, ssl.TLSVersion.TLSv1_3)

    def test_pkcs11_signer_rejects_non_p256_and_bad_token_output(self):
        with self.assertRaisesRegex(ValueError, "P-256"):
            sdk.Pkcs11Signer(None, ec.generate_private_key(ec.SECP384R1()).public_key(), mechanism="x")

        class Broken:
            def sign(self, data, mechanism=None):
                return b"\x00" * 10
        with self.assertRaises(sdk.MlbpSecurityError):
            sdk.Pkcs11Signer(Broken(), self._key().public_key(), mechanism="x").sign(b"data")


# Don't rerun the inherited MindLabsSdkTest cases here.
for _name in [n for n in dir(MindLabsSdkTest) if n.startswith("test_")]:
    setattr(SignerTest, _name, None)
del MindLabsSdkTest

if __name__ == "__main__":
    unittest.main()
