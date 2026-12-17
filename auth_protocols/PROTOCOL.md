# Kerberos-style Authentication Protocol (Group 05)

Files: `kdc.py` (TCP 8800, on `kdc`), `service.py` (TCP 8801, on `web-hq`), `client.py` (on `client-br`),
`kcommon.py` (shared crypto helpers), `init_db.py` (lab database), `test_kerberos.py` (tests).

## 1. Purpose

A staff member on `client-br` must prove their identity to a service on `web-hq` without the
password ever crossing the network, and without the service knowing any user password.
A trusted third party, the KDC (`kdc`, 10.5.1.20), authenticates the user once and issues tickets.
The service trusts tickets, not passwords.

| Exchange | Between | Result |
|----------|---------|--------|
| AS  | Client and KDC | Ticket-Granting Ticket (TGT) and session key `K_c,tgs` |
| TGS | Client and KDC | Service ticket (ST) and session key `K_c,s` |
| AP  | Client and Service | Mutual authentication and a confirmed fresh key `K_app` |

## 2. Notation

| Symbol | Meaning |
|--------|---------|
| `C`, `S`, `KDC`, `TGS` | Client principal (e.g. `staff01`), service (`svc-web-hq`), key distribution center, ticket-granting service (`krbtgt`) |
| `K_c` | Long-term key of `C`, derived from the password with scrypt (never sent) |
| `K_tgs` | Long-term key known only to the KDC, used to lock TGTs (never sent) |
| `K_s` | Long-term key shared by the KDC and the service `S` (never sent) |
| `K_c,tgs`, `K_c,s` | Fresh session keys made by the KDC with HKDF |
| `K_app` | Fresh application key made by client and service with HKDF after the AP exchange |
| `N1`, `N2`, `N3`, `Ns` | Random 16-byte nonces from `os.urandom` |
| `T1`, `T2`, `T3` | Timestamps (UTC seconds) |
| `{m}K` | `m` encrypted and authenticated with AES-256-GCM under `K` (fresh random 96-bit nonce per message) |

## 3. Parameters

| Parameter | Value |
|-----------|-------|
| Freshness window | 60 seconds: `abs(now - T) <= 60` |
| TGT lifetime / service ticket lifetime | 10 hours / 5 minutes |
| Replay cache | KDC and service store `(exchange, principal, nonce, timestamp)` until `timestamp + 60 s`; a repeated entry is refused |
| Password to key | `K_c = scrypt(password, salt = "AABU-SCP-g05:" + C, N = 2^15, r = 8, p = 1)` |
| Session key derivation | HKDF-SHA256 with a distinct `info` label per purpose and the request nonces as salt |
| AEAD associated data (aad) | Message type, principals and nonce of the request (shown per message below), so a ciphertext cannot be moved to another message, user, service or request |
| Wire format | 4-byte length + JSON; binary fields in base64 |

## 4. Messages

### Step 1: AS exchange (client obtains a TGT)

```
1. C   -> KDC : C, TGS, N1, { T1 }K_c                          aad: AS-REQ|C|TGS|N1
2. KDC -> C   : { K_c,tgs, N1, TGS, L_tgt }K_c , TGT             aad: AS-REP|C
                TGT = { C, K_c,tgs, T_iat, L_tgt }K_tgs          aad: TGT
```

KDC checks on message 1: `C` exists; `{T1}K_c` opens (this is pre-authentication: it proves the
client knows the password); `T1` is inside the 60 s window; `(C, N1, T1)` is not in the replay cache.

Client checks on message 2: the body opens with `K_c` (a wrong password or a fake KDC fails here);
the returned `N1` equals the one sent. The client cannot read or change the TGT (locked with `K_tgs`).

### Step 2: TGS exchange (client obtains a service ticket)

```
3. C   -> KDC : S, N2, TGT, { C, T2 }K_c,tgs                     aad: TGS-REQ|C|S|N2
4. KDC -> C   : { K_c,s, N2, S, L_st }K_c,tgs , ST               aad: TGS-REP|C|S
                ST = { C, K_c,s, T_iat, L_st }K_s                aad: ST|S
```

`{C, T2}K_c,tgs` is the authenticator: it proves the sender holds the TGT's session key, so a stolen
TGT alone is useless. KDC checks: TGT opens with `K_tgs` and has not expired; the authenticator opens
with the key inside the TGT; its principal equals the TGT's principal; `T2` is fresh; `(C, N2, T2)` is new.

### Step 3: AP exchange (mutual authentication and key confirmation)

```
5. C -> S : ST, N3, { C, T3 }K_c,s                               aad: AP-REQ|C|S|N3
6. S -> C : { N3, Ns, S }K_c,s                                   aad: AP-REP|C|S

   Both sides: K_app = HKDF( K_c,s , salt = N3 || Ns , info = "AABU-SCP-g05 AP application key" )

7. C -> S : { Ns }K_app                                          aad: AP-FIN|C
8. S -> C : { ok, C, welcome }K_app                              aad: AP-OK|C
```

- Message 6 is the service proving itself: only the real service can open `ST`, so only it knows
  `K_c,s` and can return the client's `N3` in a valid ciphertext. A fake service fails here.
- Messages 7 and 8 confirm that both sides derived the same fresh `K_app`. Replaying message 5 does
  not help an attacker, who would also have to produce message 7 without `K_c,s`.

## 5. Failure policy

Every failure on the network side returns the same message `{"error": "AUTH_FAILED"}`: unknown user,
wrong password, stale timestamp, replay, tampered or expired ticket. The reason is written only to the
server's own log. The client prints the single line `Authentication failed`.

## 6. What each control stops

| Attack | Control | Test |
|--------|---------|------|
| Password sniffing | Password and `K_c` never leave the client | T11 |
| Replay of AS-REQ, TGS-REQ or AP-REQ | 60 s window + replay cache | T12b |
| Old reply replayed to the client | Reply contains the client's fresh nonce | `test_fake_service_detected` |
| Stolen TGT or ticket | Authenticator needs the session key | `test_stolen_*` |
| Tampered ticket | AES-GCM authentication tag | `test_tampered_tgt_refused` |
| Expired ticket | `T_iat + lifetime` check | `test_expired_tgt_refused` |
| Fake service | Mutual authentication (message 6) | `test_fake_service_detected` |
| Ciphertext moved to another context | aad binds message type, principals and nonce | all |
| Learning which part was wrong | One generic error | `test_t11_errors_reveal_nothing` |

## 7. Limits (for the report)

- An attacker who captures a valid message 1 or 2 can try an offline dictionary attack on `K_c`;
  scrypt makes each guess expensive, and strong passwords are required.
- The KDC is a single point of trust and failure; in the lab its database holds every key.
- Clocks must agree within the window (in the lab all containers share the host clock).
- The replay cache is in memory: a restart empties it, so a replay is still refused only while the
  timestamp is inside the window and the KDC/service has not restarted in that time.

## 8. Weak variant (to be added in `attacks/replay/`)

A copy of the protocol without timestamps and without a replay cache, used for T12a (replay succeeds)
and compared with this protocol for T12b (replay refused). It is never part of the final configuration.
