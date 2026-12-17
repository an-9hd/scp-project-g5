# M3: VPN, Firewall, Kerberos, and Security Testing

## Overview
This milestone completes the implementation and verification of the IKEv2/IPsec site-to-site VPN, gateway firewall hardening, Kerberos-style authentication protocol, and attack-based testing for Group 05.

---

## 1. IKEv2/IPsec VPN (strongSwan)

### Configuration
- **Gateways:** `gw-hq` (172.16.5.10) ↔ `gw-branch` (172.16.5.20)
- **Authentication:** Certificate-based (pubkey), no PSK
- **Proposals:** `aes256gcm16-prfsha384-ecp384` (AEAD + ECDH PFS)
- **Traffic Selectors:** HQ LAN `10.5.1.0/24` ↔ Branch LAN `10.5.2.0/24`
- **Revocation:** strict CRL checking

### Verification
- Tunnel established automatically on lab startup.
- `swanctl --list-sas` confirms active CHILD_SA.
- WAN captures (`evidence/pcaps/`) show only IKE and ESP between gateways.

---

## 2. Gateway Hardening (T8 / T9 / T10)

- **T8:** Gateway rejects mismatched or rogue certificates (staff and rogue CA tests).
- **T9:** WAN traffic dropped when tunnel is down (fail-closed).
- **T10:** Attacker has no route into HQ LAN.

### T8 Test Results
| Test | Outcome |
|------|---------|
| Staff cert as gateway | Refused (CHILD_SA not established) |
| Rogue CA cert | Refused (CHILD_SA not established) |

---

## 3. Kerberos-Style Authentication Protocol (T11)

### Components
- `kdc.py` — Key Distribution Center (AS, TGS)
- `client.py` — Staff client (AS_REQ, TGS_REQ, AP_REQ)
- `service.py` — Kerberos-protected service
- `kcommon.py` — Shared primitives (AEAD, HKDF)

### Security Properties
- Nonces and timestamps with freshness window
- Replay cache
- Long-term keys never transmitted
- Mutual authentication
- Authenticated encryption for tickets/authenticators

### Test Results (`test_kerberos.py`)
All tests pass:
- New session key per login
- Expired TGT refused
- Fake service detected
- Replay AP_REQ / AS_REQ / TGS_REQ rejected
- Stale authenticator refused
- Stolen TGT without session key useless
- Stolen ticket without session key useless

---

## 4. Attack Tests

### 4.1 Downgrade & Weak Configuration (T13)
| Test | Result |
|------|--------|
| TLS 1.0 | Rejected |
| TLS 1.1 | Rejected |
| Weak cipher (non-AEAD) | Rejected |
| Weak IKE proposal (aes128-sha1-modp1024) | Failed to establish |

### 4.2 MITM (T8)
- Staff certificate impersonation: refused.
- Rogue CA certificate: refused.

### 4.3 Replay (T11)
- Replayed AP_REQ / AS_REQ / TGS_REQ all rejected by KDC/service.

---

## 5. Evidence & Captures
- `evidence/M3_SecurityTests.md` (and `.xlsx`)
- `evidence/testssl/` — TLS scan results
- `evidence/pcaps/` — WAN captures
- `evidence/sanitized_logs/` — Logs

---

## 6. Reproducibility
All components can be rebuilt from scratch following `README.md` and running scripts in order.