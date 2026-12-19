import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import VerificationError

from charles_p12 import (LOG_LIST, checked_chain, fingerprint, hostname_value, load_logs, make_p12,
                         require_lab_scts, verify_scts, write_new)


def cert(subject, key, issuer, signer, ca, now, expired=False):
    subject_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    signer_name = issuer.subject if issuer else subject_name
    builder = (x509.CertificateBuilder()
               .subject_name(subject_name).issuer_name(signer_name)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(days=2))
               .not_valid_after(now + timedelta(days=-1 if expired else 30))
               .add_extension(x509.BasicConstraints(ca, None), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
               .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                            key_encipherment=False, data_encipherment=False,
                                            key_agreement=False, key_cert_sign=ca, crl_sign=ca,
                                            encipher_only=False, decipher_only=False), critical=True))
    if not ca:
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(subject)]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    return builder.sign(signer, hashes.SHA256())


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.now = datetime.now(timezone.utc)
        cls.root_key = ec.generate_private_key(ec.SECP256R1())
        cls.root = cert("Test Root", cls.root_key, None, cls.root_key, True, cls.now)
        cls.intermediate_key = ec.generate_private_key(ec.SECP256R1())
        cls.intermediate = cert("Test Intermediate", cls.intermediate_key, cls.root,
                                cls.root_key, True, cls.now)
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.leaf = cert("lab.example", cls.key, cls.intermediate, cls.intermediate_key,
                        False, cls.now)

    def chain(self, **options):
        args = dict(leaf=self.leaf, key=self.key, candidates=[self.intermediate],
                    roots=[self.root], hostname="lab.example", now=self.now)
        args.update(options)
        return checked_chain(**args)

    def test_valid_chain_and_roundtrip(self):
        chain = self.chain(candidates=[self.leaf, self.intermediate, self.intermediate])
        self.assertEqual([fingerprint(c) for c in chain],
                         [fingerprint(c) for c in [self.leaf, self.intermediate, self.root]])
        payload = make_p12(self.key, chain, "lab.example", b"test-password")
        _, leaf, extras = pkcs12.load_key_and_certificates(payload, b"test-password")
        self.assertEqual(fingerprint(leaf), fingerprint(self.leaf))
        self.assertEqual([fingerprint(c) for c in extras], [fingerprint(self.intermediate)])
        with self.assertRaises(ValueError):
            pkcs12.load_key_and_certificates(payload, b"incorrect")

    def test_wrong_key(self):
        with self.assertRaisesRegex(ValueError, "clave privada"):
            self.chain(key=self.intermediate_key)

    def test_wrong_host(self):
        with self.assertRaises(VerificationError):
            self.chain(hostname="another.example")

    def test_missing_intermediate(self):
        with self.assertRaises(VerificationError):
            self.chain(candidates=[])

    def test_untrusted_chain(self):
        other = ec.generate_private_key(ec.SECP256R1())
        wrong = cert("Other Root", other, None, other, True, self.now)
        with self.assertRaises(VerificationError):
            self.chain(roots=[wrong])

    def test_expired(self):
        leaf = cert("lab.example", self.key, self.intermediate, self.intermediate_key,
                    False, self.now, expired=True)
        with self.assertRaises(VerificationError):
            self.chain(leaf=leaf)

    def test_no_embedded_scts(self):
        self.assertEqual(verify_scts(self.leaf, self.intermediate, {}), [])
        with self.assertRaisesRegex(ValueError, "dos SCT"):
            require_lab_scts([])

    def test_sct_profile_policy(self):
        a = {"id": "1", "operator": "a", "status": "VALID"}
        b = {"id": "2", "operator": "b", "status": "VALID"}
        require_lab_scts([a, b])
        with self.assertRaises(ValueError):
            require_lab_scts([a, dict(b, status="INVALID")])
        with self.assertRaises(ValueError):
            require_lab_scts([a, dict(b, operator="a")])
        with self.assertRaises(ValueError):
            require_lab_scts([a, a])

    def test_hostname_restrictions(self):
        for invalid in ("https://lab.example", "*.example", "lab.example:443", "localhost"):
            with self.subTest(hostname=invalid), self.assertRaises(ValueError):
                hostname_value(invalid)
        self.assertEqual(hostname_value("Lab.Example."), "lab.example")

    def test_public_log_snapshot(self):
        version, timestamp, logs = load_logs(LOG_LIST)
        self.assertTrue(version and timestamp)
        self.assertGreaterEqual(len(logs), 2)

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "one.p12"
            write_new(out, b"old")
            with self.assertRaises(FileExistsError):
                write_new(out, b"new")
            self.assertEqual(out.read_bytes(), b"old")


if __name__ == "__main__":
    unittest.main()
