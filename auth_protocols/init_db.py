#!/usr/bin/env python3
"""
init_db.py - create the KDC database and the service key (lab only).

Usage (from the repo root, on the host or inside any lab node):
    python3 auth_protocols/init_db.py staff01:SomePassword1 staff02:SomePassword2

It writes two files into auth_protocols/secrets/:
    kdc_db.json        user keys K_c, ticket-granting key K_tgs, service keys
    svc-web-hq.key     the service's long-term key K_s

These files are SECRET. They must never be committed (SR11).
Add this line to .gitignore:   auth_protocols/secrets/
Passwords are given on the command line only to create the lab database;
they are never stored: only the scrypt-derived keys are.
"""
import argparse
import json
import os
import sys

from kcommon import SERVICE_NAME, derive_user_key


def write_secret(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    try:
        os.chmod(path, 0o600)  # owner only (has no effect on some Windows mounts)
    except OSError:
        pass


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description="Create the KDC database (lab only)")
    ap.add_argument("users", nargs="+", help="user:password pairs, e.g. staff01:Secret123")
    ap.add_argument("--out", default=os.path.join(here, "secrets"))
    args = ap.parse_args()

    users = {}
    for pair in args.users:
        if ":" not in pair:
            sys.exit("each user must be given as user:password")
        name, password = pair.split(":", 1)
        if not name or len(password) < 8:
            sys.exit("user name is required and the password needs 8+ characters")
        users[name] = derive_user_key(password, name).hex()

    db = {
        "users": users,
        "k_tgs": os.urandom(32).hex(),
        "services": {SERVICE_NAME: os.urandom(32).hex()},
    }

    os.makedirs(args.out, exist_ok=True)
    write_secret(os.path.join(args.out, "kdc_db.json"), json.dumps(db, indent=2))
    write_secret(os.path.join(args.out, SERVICE_NAME + ".key"), db["services"][SERVICE_NAME])
    print("created %s with %d user(s): %s" % (args.out, len(users), ", ".join(users)))
    print("DO NOT COMMIT this folder. Add 'auth_protocols/secrets/' to .gitignore")


if __name__ == "__main__":
    main()
