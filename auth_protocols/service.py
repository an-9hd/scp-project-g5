#!/usr/bin/env python3
"""
service.py - the Kerberos-protected service (AP exchange), TCP 8801, runs on `web-hq`.

    python3 auth_protocols/service.py --key auth_protocols/secrets/svc-web-hq.key

The service knows only its own key K_s. It never talks to the KDC and never
sees a password: it trusts a ticket that only the KDC could have made.

Messages (see PROTOCOL.md step 3):
    5. C -> S : ST, N3, { C, T3 }K_c,s            (client proves who it is)
    6. S -> C : { N3, Ns }K_c,s                    (service proves who it is)
    7. C -> S : { Ns }K_app                        (client confirms the new key)
    8. S -> C : { ok, welcome }K_app               (access granted)
"""
import argparse
import logging

from kcommon import (
    FRESHNESS_WINDOW, GENERIC_ERROR, SERVICE_NAME, AuthError, ReplayCache, b64d,
    check_fresh, check_ticket_valid, hkdf, key_fingerprint, make_server,
    new_nonce, parse_nonce, recv_msg, seal, send_msg, setup_logging, unseal,
)

log = logging.getLogger("service")


class Service:
    def __init__(self, k_s: bytes):
        self.k_s = k_s
        self.replay = ReplayCache(FRESHNESS_WINDOW)
        self.last_fingerprint = {}  # principal -> fingerprint (used by tests/evidence)

    def run_ap(self, sock):
        # ---- message 5: open the service ticket and the authenticator ----
        req = recv_msg(sock)
        if req.get("type") != "AP-REQ":
            raise AuthError("expected AP-REQ")
        n3 = req["n3"]
        n3_raw = parse_nonce(n3)

        st = unseal(self.k_s, req["st"], "ST|%s" % SERVICE_NAME)
        check_ticket_valid(st)
        c = st["c"]
        k_c_s = b64d(st["key"])

        auth = unseal(k_c_s, req["auth"], "AP-REQ|%s|%s|%s" % (c, SERVICE_NAME, n3))
        if auth.get("c") != c:
            raise AuthError("authenticator principal differs from ticket")
        t3 = auth.get("t")
        check_fresh(t3)
        if not self.replay.check_and_add(("AP", c, n3, t3), t3):
            raise AuthError("AP-REQ replay detected for %r" % (c,))

        # ---- message 6: prove we are the real service (mutual authentication) ----
        # Only the real service could open the ticket, so only it knows K_c,s
        # and can return the client's N3 inside a valid ciphertext.
        ns = new_nonce()
        send_msg(sock, {
            "type": "AP-REP",
            "body": seal(k_c_s, {"n3": n3, "ns": ns, "s": SERVICE_NAME},
                         "AP-REP|%s|%s" % (c, SERVICE_NAME)),
        })

        # Both sides now derive a brand-new application key from K_c,s and both nonces.
        k_app = hkdf(k_c_s, "AABU-SCP-g05 AP application key", n3_raw + parse_nonce(ns))

        # ---- message 7: the client must prove it holds the same fresh key ----
        fin = recv_msg(sock)
        if fin.get("type") != "AP-FIN":
            raise AuthError("expected AP-FIN")
        if unseal(k_app, fin["body"], "AP-FIN|%s" % c).get("ns") != ns:
            raise AuthError("key confirmation failed")

        # ---- message 8: access granted ----
        send_msg(sock, {
            "type": "AP-OK",
            "body": seal(k_app, {"ok": True, "c": c, "msg": "Welcome %s, access granted" % c},
                         "AP-OK|%s" % c),
        })
        fp = key_fingerprint(k_app)
        self.last_fingerprint[c] = fp
        log.info("AP OK principal=%s session-key-fingerprint=%s", c, fp)

    def serve_connection(self, sock, peer):
        try:
            self.run_ap(sock)
        except Exception as exc:
            log.warning("request from %s REFUSED: %s", peer[0], exc)
            try:
                send_msg(sock, dict(GENERIC_ERROR))
            except OSError:
                pass


def build_server(k_s: bytes, host: str, port: int):
    service = Service(k_s)
    return make_server(host, port, service.serve_connection), service


def main():
    ap = argparse.ArgumentParser(description="Kerberos-protected service (lab only)")
    ap.add_argument("--key", required=True, help="path to svc-web-hq.key (from init_db.py)")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8801)
    args = ap.parse_args()

    setup_logging()
    with open(args.key, encoding="utf-8") as f:
        k_s = bytes.fromhex(f.read().strip())
    server, _ = build_server(k_s, args.host, args.port)
    log.info("service %s listening on %s:%d", SERVICE_NAME, args.host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
