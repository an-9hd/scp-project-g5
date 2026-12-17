#!/usr/bin/env python3
"""
test_kerberos.py - automated tests for the Kerberos-style protocol (T11 + replay/tamper cases).

Run from the repo root:
    python3 -m unittest auth_protocols/test_kerberos.py -v
or:
    python3 auth_protocols/test_kerberos.py

It starts a KDC and a service on 127.0.0.1 (random ports), so it needs no lab.
Each test says which row of the test matrix it supports.
"""
import os
import socket
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import client
import kdc as kdc_mod
import service as svc_mod
from kcommon import (
    GENERIC_ERROR, SERVICE_NAME, TGS_NAME, AuthError, b64e, derive_user_key,
    hkdf, key_fingerprint, new_nonce, parse_nonce, recv_msg, seal, send_msg,
)

GOOD_PW = "correct horse battery"
BAD_PW = "wrong password here"


class KerberosTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k_c = derive_user_key(GOOD_PW, "staff01")
        cls.k_tgs = os.urandom(32)
        cls.k_s = os.urandom(32)
        db = {
            "users": {"staff01": cls.k_c.hex()},
            "k_tgs": cls.k_tgs.hex(),
            "services": {SERVICE_NAME: cls.k_s.hex()},
        }
        cls.kdc_srv, cls.kdc = kdc_mod.build_server(db, "127.0.0.1", 0)
        cls.svc_srv, cls.svc = svc_mod.build_server(cls.k_s, "127.0.0.1", 0)
        for srv in (cls.kdc_srv, cls.svc_srv):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        cls.kdc_addr = ("127.0.0.1", cls.kdc_srv.server_address[1])
        cls.svc_addr = ("127.0.0.1", cls.svc_srv.server_address[1])

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.kdc_srv, cls.svc_srv):
            srv.shutdown()
            srv.server_close()

    # ---- helpers to build raw messages (to play the attacker) -------------
    def raw_as_req(self, user="staff01", key=None, t=None):
        key = key or self.k_c
        n1 = new_nonce()
        t = int(time.time()) if t is None else t
        pa = seal(key, {"t": t}, "AS-REQ|%s|%s|%s" % (user, TGS_NAME, n1))
        return {"type": "AS-REQ", "c": user, "tgs": TGS_NAME, "n1": n1, "pa": pa}

    def get_tgt(self):
        return client.as_exchange(self.kdc_addr, "staff01", self.k_c)  # (K_c,tgs, TGT)

    def raw_tgs_req(self, k_c_tgs, tgt, t=None):
        n2 = new_nonce()
        t = int(time.time()) if t is None else t
        auth = seal(k_c_tgs, {"c": "staff01", "t": t},
                    "TGS-REQ|staff01|%s|%s" % (SERVICE_NAME, n2))
        return {"type": "TGS-REQ", "s": SERVICE_NAME, "n2": n2, "tgt": tgt, "auth": auth}

    def raw_ap_req(self, st, k_c_s, t=None):
        n3 = new_nonce()
        t = int(time.time()) if t is None else t
        auth = seal(k_c_s, {"c": "staff01", "t": t},
                    "AP-REQ|staff01|%s|%s" % (SERVICE_NAME, n3))
        return {"type": "AP-REQ", "st": st, "n3": n3, "auth": auth}

    def service_reply(self, msg):
        with socket.create_connection(self.svc_addr, timeout=5) as s:
            send_msg(s, msg)
            return recv_msg(s)

    # ---- T11: right password ---------------------------------------------
    def test_t11_valid_login_and_mutual_auth(self):
        k_app, msg = client.login(self.kdc_addr, self.svc_addr, "staff01", GOOD_PW)
        self.assertIn("access granted", msg)
        # both sides derived the SAME fresh key (key confirmation)
        self.assertEqual(self.svc.last_fingerprint["staff01"], key_fingerprint(k_app))

    # ---- T11: wrong password ---------------------------------------------
    def test_t11_wrong_password_refused(self):
        with self.assertRaises(AuthError):
            client.login(self.kdc_addr, self.svc_addr, "staff01", BAD_PW)

    def test_t11_errors_reveal_nothing(self):
        """Unknown user, wrong password, stale time, replay: the network sees ONE error."""
        wrong_pw = client.rpc(self.kdc_addr, self.raw_as_req(key=derive_user_key(BAD_PW, "staff01")))
        unknown = client.rpc(self.kdc_addr, self.raw_as_req(user="nobody"))
        stale = client.rpc(self.kdc_addr, self.raw_as_req(t=int(time.time()) - 120))
        for reply in (wrong_pw, unknown, stale):
            self.assertEqual(reply, GENERIC_ERROR)

    # ---- freshness and replay (T12b: the FIXED protocol rejects replays) ----
    def test_replay_as_req_rejected(self):
        req = self.raw_as_req()
        self.assertEqual(client.rpc(self.kdc_addr, req)["type"], "AS-REP")
        self.assertEqual(client.rpc(self.kdc_addr, req), GENERIC_ERROR)

    def test_replay_tgs_req_rejected(self):
        k_c_tgs, tgt = self.get_tgt()
        req = self.raw_tgs_req(k_c_tgs, tgt)
        self.assertEqual(client.rpc(self.kdc_addr, req)["type"], "TGS-REP")
        self.assertEqual(client.rpc(self.kdc_addr, req), GENERIC_ERROR)

    def test_replay_ap_req_rejected(self):
        k_c_tgs, tgt = self.get_tgt()
        k_c_s, st = client.tgs_exchange(self.kdc_addr, "staff01", SERVICE_NAME, tgt, k_c_tgs)
        req = self.raw_ap_req(st, k_c_s)
        # first use: the service answers with message 6 (we stop there)
        self.assertEqual(self.service_reply(req)["type"], "AP-REP")
        # the attacker replays the captured message 5: refused
        self.assertEqual(self.service_reply(req), GENERIC_ERROR)

    def test_stale_authenticator_refused_by_kdc_and_service(self):
        k_c_tgs, tgt = self.get_tgt()
        old = int(time.time()) - 120
        self.assertEqual(client.rpc(self.kdc_addr, self.raw_tgs_req(k_c_tgs, tgt, t=old)),
                         GENERIC_ERROR)
        k_c_s, st = client.tgs_exchange(self.kdc_addr, "staff01", SERVICE_NAME, tgt, k_c_tgs)
        self.assertEqual(self.service_reply(self.raw_ap_req(st, k_c_s, t=old)), GENERIC_ERROR)

    # ---- tampering and stolen tickets ---------------------------------------
    def test_tampered_tgt_refused(self):
        k_c_tgs, tgt = self.get_tgt()
        bad = tgt[:-6] + ("AAAAAA" if tgt[-6:] != "AAAAAA" else "BBBBBB")
        self.assertEqual(client.rpc(self.kdc_addr, self.raw_tgs_req(k_c_tgs, bad)), GENERIC_ERROR)

    def test_expired_tgt_refused(self):
        k_c_tgs = os.urandom(32)
        old_tgt = seal(self.k_tgs, {"c": "staff01", "key": b64e(k_c_tgs),
                                    "iat": int(time.time()) - 11 * 3600, "life": 10 * 3600}, "TGT")
        self.assertEqual(client.rpc(self.kdc_addr, self.raw_tgs_req(k_c_tgs, old_tgt)), GENERIC_ERROR)

    def test_stolen_ticket_without_session_key_is_useless(self):
        """The attacker has the service ticket but not K_c,s, so it cannot build the authenticator."""
        k_c_tgs, tgt = self.get_tgt()
        _, st = client.tgs_exchange(self.kdc_addr, "staff01", SERVICE_NAME, tgt, k_c_tgs)
        forged = self.raw_ap_req(st, os.urandom(32))
        self.assertEqual(self.service_reply(forged), GENERIC_ERROR)

    def test_stolen_tgt_without_session_key_is_useless(self):
        _, tgt = self.get_tgt()
        forged = self.raw_tgs_req(os.urandom(32), tgt)
        self.assertEqual(client.rpc(self.kdc_addr, forged), GENERIC_ERROR)

    # ---- mutual authentication: a fake service must be detected -------------
    def test_fake_service_detected(self):
        """A rogue service cannot open the ticket, so it cannot answer correctly."""
        def rogue(sock):
            recv_msg(sock)
            fake = seal(os.urandom(32), {"n3": "x", "ns": new_nonce(), "s": SERVICE_NAME}, "AP-REP|x")
            send_msg(sock, {"type": "AP-REP", "body": fake})

        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def accept_once():
            conn, _ = listener.accept()
            with conn:
                rogue(conn)
        threading.Thread(target=accept_once, daemon=True).start()
        try:
            with self.assertRaises(AuthError):
                client.login(self.kdc_addr, ("127.0.0.1", listener.getsockname()[1]),
                             "staff01", GOOD_PW)
        finally:
            listener.close()

    # ---- freshness of session keys ------------------------------------------
    def test_every_login_gets_a_new_session_key(self):
        k1, _ = client.login(self.kdc_addr, self.svc_addr, "staff01", GOOD_PW)
        k2, _ = client.login(self.kdc_addr, self.svc_addr, "staff01", GOOD_PW)
        self.assertNotEqual(k1, k2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
