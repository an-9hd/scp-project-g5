#!/usr/bin/env python3
import os
import sys
import json
import base64
import argparse

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


# ---------------- MAC ----------------
def do_mac(alg: str, key: bytes, msg: bytes) -> bytes:
    if alg == "sha256":
        h = hashes.SHA256()
    elif alg == "sha512":
        h = hashes.SHA512()
    else:
        raise ValueError("Unsupported hash")
    m = hmac.HMAC(key, h)
    m.update(msg)
    return m.finalize()


def cmd_mac(args):
    key = b64d(args.key)
    msg = open(args.infile, "rb").read()
    tag = do_mac(args.alg, key, msg)
    if args.out:
        open(args.out, "w").write(b64e(tag))
    else:
        print(b64e(tag))


# ---------------- SIGN / VERIFY (Ed25519) ----------------
def cmd_sign(args):
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()

    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    msg = open(args.infile, "rb").read()
    sig = priv.sign(msg)

    out = {
        "public_key": b64e(raw_pub),
        "private_key": b64e(raw_priv),
        "signature": b64e(sig),
    }
    if args.out:
        open(args.out, "w").write(json.dumps(out, indent=2))
    else:
        print(json.dumps(out, indent=2))


def cmd_verify(args):
    data = json.load(open(args.infile))
    pub = ed25519.Ed25519PublicKey.from_public_bytes(b64d(data["public_key"]))
    sig = b64d(data["signature"])
    msg = open(args.msg, "rb").read()
    try:
        pub.verify(sig, msg)
        print("OK")
    except Exception:
        print("FAIL")
        sys.exit(1)


# ---------------- AEAD ENCRYPT / DECRYPT ----------------
def cmd_encrypt(args):
    key = b64d(args.key)
    nonce = os.urandom(12)
    msg = open(args.infile, "rb").read()

    if args.alg == "aesgcm":
        aead = AESGCM(key)
    elif args.alg == "chacha":
        aead = ChaCha20Poly1305(key)
    else:
        raise ValueError("Unsupported AEAD")

    ct = aead.encrypt(nonce, msg, None)
    out = {"nonce": b64e(nonce), "ciphertext": b64e(ct)}
    if args.out:
        open(args.out, "w").write(json.dumps(out, indent=2))
    else:
        print(json.dumps(out, indent=2))


def cmd_decrypt(args):
    data = json.load(open(args.infile))
    key = b64d(args.key)
    nonce = b64d(data["nonce"])
    ct = b64d(data["ciphertext"])

    if args.alg == "aesgcm":
        aead = AESGCM(key)
    elif args.alg == "chacha":
        aead = ChaCha20Poly1305(key)
    else:
        raise ValueError("Unsupported AEAD")

    pt = aead.decrypt(nonce, ct, None)
    if args.out:
        open(args.out, "wb").write(pt)
    else:
        sys.stdout.buffer.write(pt)


# ---------------- ECDH (X25519) ----------------
def cmd_ecdh(args):
    priv_a = x25519.X25519PrivateKey.generate()
    pub_a = priv_a.public_key()
    priv_b = x25519.X25519PrivateKey.generate()
    pub_b = priv_b.public_key()

    shared_a = priv_a.exchange(pub_b)
    shared_b = priv_b.exchange(pub_a)
    assert shared_a == shared_b

    # Derive symmetric key with HKDF
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"scp-ecdh",
    ).derive(shared_a)

    out = {
        "shared_secret": b64e(shared_a),
        "derived_key": b64e(derived),
    }
    print(json.dumps(out, indent=2))


# ---------------- MAIN ----------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SCP crypto tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # MAC
    p_mac = sub.add_parser("mac", help="Compute HMAC")
    p_mac.add_argument("--alg", choices=["sha256", "sha512"], default="sha256")
    p_mac.add_argument("--key", required=True)
    p_mac.add_argument("--in", dest="infile", required=True)
    p_mac.add_argument("--out")
    p_mac.set_defaults(func=cmd_mac)

    # SIGN
    p_sign = sub.add_parser("sign", help="Sign a file with Ed25519")
    p_sign.add_argument("--in", dest="infile", required=True)
    p_sign.add_argument("--out")
    p_sign.set_defaults(func=cmd_sign)

    # VERIFY
    p_verify = sub.add_parser("verify", help="Verify Ed25519 signature")
    p_verify.add_argument("--in", dest="infile", required=True)
    p_verify.add_argument("--msg", required=True)
    p_verify.set_defaults(func=cmd_verify)

    # ENCRYPT
    p_enc = sub.add_parser("encrypt", help="AEAD encrypt")
    p_enc.add_argument("--alg", choices=["aesgcm", "chacha"], default="aesgcm")
    p_enc.add_argument("--key", required=True)
    p_enc.add_argument("--in", dest="infile", required=True)
    p_enc.add_argument("--out")
    p_enc.set_defaults(func=cmd_encrypt)

    # DECRYPT
    p_dec = sub.add_parser("decrypt", help="AEAD decrypt")
    p_dec.add_argument("--alg", choices=["aesgcm", "chacha"], default="aesgcm")
    p_dec.add_argument("--key", required=True)
    p_dec.add_argument("--in", dest="infile", required=True)
    p_dec.add_argument("--out")
    p_dec.set_defaults(func=cmd_decrypt)

    # ECDH
    p_ecdh = sub.add_parser("ecdh", help="X25519 key agreement")
    p_ecdh.set_defaults(func=cmd_ecdh)

    args = parser.parse_args()
    args.func(args)