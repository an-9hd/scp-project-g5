#!/usr/bin/env python3
"""
kdc.py - Key Distribution Center (AS + TGS exchanges), TCP 8800, runs on `kdc`.

    python3 auth_protocols/kdc.py --db auth_protocols/secrets/kdc_db.json

The KDC is the trusted third party. It knows every user's long-term key K_c,
the ticket-granting key K_tgs and each service's key K_s. It never sends any
of them: it sends tickets and fresh session keys instead.

Failure policy: whatever goes wrong, the client receives the same message
{"error": "AUTH_FAILED"}. The real reason is written to the KDC's own log.
"""
import argparse
import json
import logging
import os
import time

from kcommon import (
    FRESHNESS_WINDOW, GENERIC_ERROR, ST_LIFETIME, TGS_NAME, TGT_LIFETIME,
    AuthError, ReplayCache, b64d, b64e, check_fresh, check_ticket_valid, hkdf,
    make_server, parse_nonce, recv_msg, seal, send_msg, setup_logging, unseal,
)

log = logging.getLogger("kdc")


class KDC:
    def __init__(self, db: dict):
        self.users = {u: bytes.fromhex(k) for u, k in db["users"].items()}
        self.k_tgs = bytes.fromhex(db["k_tgs"])
        self.services = {s: bytes.fromhex(k) for s, k in db["services"].items()}
        self.replay = ReplayCache(FRESHNESS_WINDOW)

    # -- Step 1: AS exchange -------------------------------------------------
    def handle_as(self, req: dict) -> dict:
        c, tgs, n1 = req["c"], req["tgs"], req["n1"]
        n1_raw = parse_nonce(n1)

        k_c = self.users.get(c)
        if k_c is None or tgs != TGS_NAME:
            raise AuthError("AS-REQ: unknown principal %r" % (c,))

        # Pre-authentication: only someone who knows the password can build this.
        # The aad binds it to this user, this TGS and THIS nonce.
        pa = unseal(k_c, req["pa"], "AS-REQ|%s|%s|%s" % (c, tgs, n1))
        t1 = pa.get("t")
        check_fresh(t1)
        if not self.replay.check_and_add(("AS", c, n1, t1), t1):
            raise AuthError("AS-REQ: replay detected for %r" % (c,))

        # Fresh session key between the client and the TGS, made with HKDF.
        k_c_tgs = hkdf(os.urandom(32), "AABU-SCP-g05 client-TGS session key", n1_raw)
        now = int(time.time())

        # The TGT is locked with K_tgs: the client carries it but cannot open it.
        tgt = seal(
            self.k_tgs,
            {"c": c, "key": b64e(k_c_tgs), "iat": now, "life": TGT_LIFETIME},
            "TGT",
        )
        # The reply body is locked with K_c: only the real user can open it.
        body = seal(
            k_c,
            {"key": b64e(k_c_tgs), "n1": n1, "tgs": TGS_NAME, "life": TGT_LIFETIME},
            "AS-REP|%s" % c,
        )
        log.info("AS-REQ OK principal=%s", c)
        return {"type": "AS-REP", "body": body, "tgt": tgt}

    # -- Step 2: TGS exchange ------------------------------------------------
    def handle_tgs(self, req: dict) -> dict:
        s, n2, tgt_blob, auth_blob = req["s"], req["n2"], req["tgt"], req["auth"]
        n2_raw = parse_nonce(n2)

        k_s = self.services.get(s)
        if k_s is None:
            raise AuthError("TGS-REQ: unknown service %r" % (s,))

        # Open the TGT (only the KDC can) and make sure it is still valid.
        tgt = unseal(self.k_tgs, tgt_blob, "TGT")
        check_ticket_valid(tgt)
        c = tgt["c"]
        k_c_tgs = b64d(tgt["key"])

        # The authenticator proves the sender holds the TGT's session key,
        # so a stolen TGT alone is useless. The aad binds it to the service and N2.
        auth = unseal(k_c_tgs, auth_blob, "TGS-REQ|%s|%s|%s" % (c, s, n2))
        if auth.get("c") != c:
            raise AuthError("TGS-REQ: authenticator principal differs from TGT")
        t2 = auth.get("t")
        check_fresh(t2)
        if not self.replay.check_and_add(("TGS", c, n2, t2), t2):
            raise AuthError("TGS-REQ: replay detected for %r" % (c,))

        k_c_s = hkdf(os.urandom(32), "AABU-SCP-g05 client-service session key", n2_raw)
        now = int(time.time())

        # The service ticket is locked with the SERVICE's key K_s.
        st = seal(
            k_s,
            {"c": c, "key": b64e(k_c_s), "iat": now, "life": ST_LIFETIME},
            "ST|%s" % s,
        )
        body = seal(
            k_c_tgs,
            {"key": b64e(k_c_s), "n2": n2, "s": s, "life": ST_LIFETIME},
            "TGS-REP|%s|%s" % (c, s),
        )
        log.info("TGS-REQ OK principal=%s service=%s", c, s)
        return {"type": "TGS-REP", "body": body, "st": st}

    # -- connection handling -------------------------------------------------
    def handle(self, req: dict) -> dict:
        kind = req.get("type")
        if kind == "AS-REQ":
            return self.handle_as(req)
        if kind == "TGS-REQ":
            return self.handle_tgs(req)
        raise AuthError("unknown message type")

    def serve_connection(self, sock, peer):
        try:
            req = recv_msg(sock)
            reply = self.handle(req)
        except Exception as exc:
            # The reason stays in the local log; the client only gets the generic error.
            log.warning("request from %s REFUSED: %s", peer[0], exc)
            reply = dict(GENERIC_ERROR)
        send_msg(sock, reply)


def build_server(db: dict, host: str, port: int):
    kdc = KDC(db)
    return make_server(host, port, kdc.serve_connection), kdc


def main():
    ap = argparse.ArgumentParser(description="Kerberos-style KDC (lab only)")
    ap.add_argument("--db", required=True, help="path to kdc_db.json (from init_db.py)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8800)
    args = ap.parse_args()

    setup_logging()
    with open(args.db, encoding="utf-8") as f:
        db = json.load(f)
    server, kdc = build_server(db, args.host, args.port)
    log.info("KDC listening on %s:%d, %d user(s), %d service(s)",
             args.host, args.port, len(kdc.users), len(kdc.services))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
