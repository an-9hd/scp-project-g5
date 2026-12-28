#!/usr/bin/env python3
"""
weak_service.py - DELIBERATELY WEAK variant of the service (T12a). LAB ONLY.

It is a copy of the AP exchange in auth_protocols/service.py with three
defences removed on purpose:
    1. no freshness check on the authenticator timestamp
    2. no replay cache
    3. no key confirmation (access is granted after message 5 alone)

It must never be part of the final configuration (FR12). It listens on port
8802 so the fixed service on 8801 keeps running next to it.

    python3 attacks/replay/weak_service.py --key auth_protocols/secrets/svc-web-hq.key
"""
import argparse
import logging
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "auth_protocols"))
from kcommon import (  # noqa: E402
    GENERIC_ERROR, SERVICE_NAME, AuthError, b64d, check_ticket_valid,
    make_server, recv_msg, seal, send_msg, setup_logging, unseal,
)

log = logging.getLogger("weak-service")


def handle(k_s):
    def serve_connection(sock, peer):
        try:
            req = recv_msg(sock)
            if req.get("type") != "AP-REQ":
                raise AuthError("expected AP-REQ")
            st = unseal(k_s, req["st"], "ST|%s" % SERVICE_NAME)
            check_ticket_valid(st)                      # the ticket still expires
            c, k_c_s = st["c"], b64d(st["key"])
            auth = unseal(k_c_s, req["auth"], "AP-REQ|%s|%s|%s" % (c, SERVICE_NAME, req["n3"]))
            if auth.get("c") != c:
                raise AuthError("authenticator principal differs from ticket")
            # WEAK: the timestamp inside `auth` is never looked at, nothing is remembered.
            log.warning("WEAK AP OK principal=%s from %s (no freshness check, no replay cache)", c, peer[0])
            send_msg(sock, {"type": "AP-OK",
                            "body": seal(k_c_s, {"ok": True, "msg": "Welcome %s (weak service)" % c},
                                         "AP-OK-WEAK|%s" % c)})
        except Exception as exc:
            log.warning("request from %s REFUSED: %s", peer[0], exc)
            try:
                send_msg(sock, dict(GENERIC_ERROR))
            except OSError:
                pass
    return serve_connection


def main():
    ap = argparse.ArgumentParser(description="Weak service for T12a (lab only)")
    ap.add_argument("--key", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8802)
    args = ap.parse_args()
    setup_logging()
    with open(args.key, encoding="utf-8") as f:
        k_s = bytes.fromhex(f.read().strip())
    server = make_server(args.host, args.port, handle(k_s))
    log.warning("WEAK service listening on %s:%d (lab only)", args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
