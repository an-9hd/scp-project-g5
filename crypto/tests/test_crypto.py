#!/usr/bin/env python3
import os
import sys
import json
import base64
import tempfile
import unittest

# نضيف مسار crypt.py عشان نقدر نستدعي الدوال مباشرة
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scp"))
import crypt as scp_crypt

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization


class TestRFC4231(unittest.TestCase):
    """Known-Answer Tests for HMAC-SHA-256 from RFC 4231"""

    def test_case_1(self):
        key = bytes.fromhex("0b" * 20)
        data = b"Hi There"
        expected = bytes.fromhex(
            "b0344c61d8db38535ca8afceaf0bf12b"
            "881dc200c9833da726e9376c2e32cff7"
        )
        self.assertEqual(scp_crypt.do_mac("sha256", key, data), expected)

    def test_case_2(self):
        key = b"Jefe"
        data = b"what do ya want for nothing?"
        expected = bytes.fromhex(
            "5bdcc146bf60754e6a042426089575c7"
            "5a003f089d2739839dec58b964ec3843"
        )
        self.assertEqual(scp_crypt.do_mac("sha256", key, data), expected)

    def test_case_3(self):
        key = bytes.fromhex("aa" * 20)
        data = bytes.fromhex("dd" * 50)
        expected = bytes.fromhex(
            "773ea91e36800e46854db8ebd09181a7"
            "2959098b3ef8c122d9635514ced565fe"
        )
        self.assertEqual(scp_crypt.do_mac("sha256", key, data), expected)


class TestRFC8032(unittest.TestCase):
    """Known-Answer Test for Ed25519 from RFC 8032 (Test Vector 1)"""

    def test_ed25519_vector_1(self):
        # Test 1 from RFC 8032 Section 7.1
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc4"
            "4449c5697b326919703bac031cae7f60"
        )
        expected_pub = bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a"
            "0ee172f3daa62325af021a68f707511a"
        )
        expected_sig = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a"
            "84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46b"
            "d25bf5f0595bbe24655141438e7a100b"
        )
        msg = b""

        priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        pub = priv.public_key()

        raw_pub = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.assertEqual(raw_pub, expected_pub)

        sig = priv.sign(msg)
        self.assertEqual(sig, expected_sig)

        # Verify
        pub.verify(sig, msg)


class TestTamper(unittest.TestCase):
    """Tamper tests: any modification must be detected"""

    def test_mac_tamper(self):
        key = b"0" * 32
        data = b"important message"
        tag = scp_crypt.do_mac("sha256", key, data)

        tampered = b"important messagf"  # last byte changed
        tag2 = scp_crypt.do_mac("sha256", key, tampered)
        self.assertNotEqual(tag, tag2)

    def test_aead_tamper(self):
        key = os.urandom(32)
        nonce = os.urandom(12)
        msg = b"secret data"
        ct = AESGCM(key).encrypt(nonce, msg, None)

        # flip one bit in ciphertext
        tampered_ct = bytearray(ct)
        tampered_ct[0] ^= 0x01

        with self.assertRaises(Exception):
            AESGCM(key).decrypt(nonce, bytes(tampered_ct), None)

    def test_signature_tamper(self):
        priv = ed25519.Ed25519PrivateKey.generate()
        pub = priv.public_key()
        msg = b"hello"
        sig = priv.sign(msg)

        # flip one bit in signature
        bad_sig = bytearray(sig)
        bad_sig[0] ^= 0x01

        with self.assertRaises(Exception):
            pub.verify(bytes(bad_sig), msg)


if __name__ == "__main__":
    unittest.main()