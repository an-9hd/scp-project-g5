# M4: Final Delivery Report — Group 05

## 1. Project Summary
Secure inter-campus communication network between HQ and Branch campuses over an untrusted WAN (Course 1305301).

- Group ID: 05
- Domain: `*.g05.scp.lab`
- HQ LAN: `10.5.1.0/24`
- Branch LAN: `10.5.2.0/24`
- WAN: `172.16.5.0/24`

## 2. Delivered Components
- Two-tier PKI (Root CA, Issuing CA, CRL) — `pki/`
- Crypto tool (`crypto/scp/crypt.py`) + 7 unit tests — `crypto/tests/test_crypto.py`
- HTTPS portal with mTLS and CRL — `tls/`
- IKEv2/IPsec VPN with certificate auth and PFS — `ipsec/`
- Kerberos-style protocol (KDC, client, service) + 13 tests — `auth_protocols/`
- Attack tests (T8, T13) — `attacks/`

## 3. Test Results
- Crypto: 7/7 OK
- Kerberos: 13/13 OK
- TLS/Portal: HTTP redirect 301, public page 200, no-cert 403, staff01 authenticated, staff03 revoked 403, CRL download OK
- Unified runner: `tests/run_all.sh` → `evidence/test_results.log`

## 4. Evidence
- `evidence/test_results.log`
- `evidence/M3_SecurityTests.md` / `.xlsx`
- `evidence/testssl/`
- `evidence/pcaps/`

## 5. Reproducibility
Follow `README.md`: lab up → `pki/build_pki.sh` → `tls/start_portal.sh` → `tests/run_all.sh`

## 6. Group Members
- Group 05