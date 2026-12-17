#!/usr/bin/env python3
"""
client.py - the staff client, runs on `client-br`.

    python3 auth_protocols/client.py --user staff01 --kdc 10.5.1.20:8800 --service 10.5.1.10:8801

The password is asked for interactively (or taken from --password / KRB_PASSWORD
for scripted lab tests). It is used only to derive K_c locally and is never sent.

Whatever goes wrong, the client prints the same line: "Authentication failed".
It does not say whether the user, the password, a ticket or a timestamp was wrong.
"""
import argparse
import getpass
import os
import socket
import sys
import time

from kcommon import (
    SERVICE_NAME, TGS_NAME, AuthError, b64d, derive_user_key, hkdf,
    key_fingerprint, new_nonce, parse_addr, parse_nonce, recv_msg, seal,
    send_msg, unseal,
)


def rpc(addr, msg: dict) -> dict:
    """One request, one reply, one connection."""
    with socket.create_connection(addr, timeout=10) as sock:
        send_msg(sock, msg)
        return recv_msg(sock)


# -- Step 1: AS exchange: get the TGT ---------------------------------------
def as_exchange(kdc, user: str, k_c: bytes):
    n1 = new_nonce()
    # Pre-authentication: a timestamp locked with K_c (proves we know the password).
    pa = seal(k_c, {"t": int(time.time())}, "AS-REQ|%s|%s|%s" % (user, TGS_NAME, n1))
    resp = rpc(kdc, {"type": "AS-REQ", "c": user, "tgs": TGS_NAME, "n1": n1, "pa": pa})
    if "error" in resp:
        raise AuthError("KDC refused the AS-REQ")
    # A wrong password, or a fake KDC, fails right here: nothing opens with K_c.
    body = unseal(k_c, resp["body"], "AS-REP|%s" % user)
    if body.get("n1") != n1 or body.get("tgs") != TGS_NAME:
        raise AuthError("AS-REP does not belong to our request")
    return b64d(body["key"]), resp["tgt"]  # K_c,tgs and the TGT (opaque to us)


# -- Step 2: TGS exchange: trade the TGT for a service ticket ---------------
def tgs_exchange(kdc, user: str, service: str, tgt: str, k_c_tgs: bytes):
    n2 = new_nonce()
    # Authenticator: who we are + now, locked with the TGT's session key.
    auth = seal(k_c_tgs, {"c": user, "t": int(time.time())},
                "TGS-REQ|%s|%s|%s" % (user, service, n2))
    resp = rpc(kdc, {"type": "TGS-REQ", "s": service, "n2": n2, "tgt": tgt, "auth": auth})
    if "error" in resp:
        raise AuthError("KDC refused the TGS-REQ")
    body = unseal(k_c_tgs, resp["body"], "TGS-REP|%s|%s" % (user, service))
    if body.get("n2") != n2 or body.get("s") != service:
        raise AuthError("TGS-REP does not belong to our request")
    return b64d(body["key"]), resp["st"]  # K_c,s and the service ticket (opaque)


# -- Step 3: AP exchange: authenticate to the service, both ways ------------
def ap_exchange(addr, user: str, service: str, st: str, k_c_s: bytes):
    n3 = new_nonce()
    auth = seal(k_c_s, {"c": user, "t": int(time.time())},
                "AP-REQ|%s|%s|%s" % (user, service, n3))
    with socket.create_connection(addr, timeout=10) as sock:
        send_msg(sock, {"type": "AP-REQ", "st": st, "n3": n3, "auth": auth})

        rep = recv_msg(sock)
        if "error" in rep:
            raise AuthError("service refused the AP-REQ")
        # Mutual authentication: only the real service can return our N3 under K_c,s.
        body = unseal(k_c_s, rep["body"], "AP-REP|%s|%s" % (user, service))
        if body.get("n3") != n3 or body.get("s") != service:
            raise AuthError("service failed mutual authentication")
        ns = body["ns"]

        k_app = hkdf(k_c_s, "AABU-SCP-g05 AP application key",
                     parse_nonce(n3) + parse_nonce(ns))
        send_msg(sock, {"type": "AP-FIN",
                        "body": seal(k_app, {"ns": ns}, "AP-FIN|%s" % user)})

        ok = recv_msg(sock)
        if "error" in ok:
            raise AuthError("service refused the key confirmation")
        result = unseal(k_app, ok["body"], "AP-OK|%s" % user)
        if not result.get("ok"):
            raise AuthError("access not granted")
    return k_app, result.get("msg", "")


def login(kdc, svc_addr, user, password, service=SERVICE_NAME, verbose=False):
    """Run AS -> TGS -> AP. Returns (application key, welcome message)."""
    say = print if verbose else (lambda *a, **k: None)
    k_c = derive_user_key(password, user)      # local only, never sent
    say("[AS ] asking the KDC for a ticket-granting ticket (password stays local)")
    k_c_tgs, tgt = as_exchange(kdc, user, k_c)
    say("[AS ] got TGT (opaque to us) and a fresh KDC session key")
    say("[TGS] showing the TGT + authenticator, asking for a ticket to %s" % service)
    k_c_s, st = tgs_exchange(kdc, user, service, tgt, k_c_tgs)
    say("[TGS] got a service ticket (opaque to us) and a fresh service session key")
    say("[AP ] presenting the ticket to the service and checking the service back")
    k_app, msg = ap_exchange(svc_addr, user, service, st, k_c_s)
    return k_app, msg


def main():
    ap = argparse.ArgumentParser(description="Kerberos-style client (lab only)")
    ap.add_argument("--user", required=True)
    ap.add_argument("--kdc", default="10.5.1.20:8800")
    ap.add_argument("--service", default="10.5.1.10:8801")
    ap.add_argument("--password", help="lab tests only; otherwise it is asked for")
    ap.add_argument("--debug", action="store_true", help="print the internal reason (local only)")
    args = ap.parse_args()

    password = args.password or os.environ.get("KRB_PASSWORD") or getpass.getpass("Password: ")
    try:
        k_app, msg = login(parse_addr(args.kdc), parse_addr(args.service),
                           args.user, password, verbose=True)
    except OSError as exc:
        print("Could not reach the server (%s)" % type(exc).__name__)
        sys.exit(2)
    except Exception as exc:
        print("Authentication failed")
        if args.debug:
            print("debug:", type(exc).__name__, exc, file=sys.stderr)
        sys.exit(1)

    print("[AP ] mutual authentication OK")
    print("      service says: %s" % msg)
    print("      session key fingerprint: %s" % key_fingerprint(k_app))


if __name__ == "__main__":
    main()
