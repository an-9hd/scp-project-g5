# Secure Inter-Campus Communication Network (Group 05)

## Project Overview
This project implements a secure communication layer between two campuses (HQ and Branch) over an untrusted WAN, following the **AABU SCP (1305301)** course specification.

- **Group ID:** 05
- **Domain:** `*.g05.scp.lab`
- **HQ LAN:** `10.5.1.0/24`
- **Branch LAN:** `10.5.2.0/24`
- **WAN:** `172.16.5.0/24`

---

## Architecture & Components

| Component | Location | Description |
|-----------|----------|-------------|
| PKI | `pki/` | Two-tier PKI (Root CA offline, Issuing CA), CRL, certificate inventory |
| Crypto Tool | `crypto/scp/crypt.py` | Python CLI for HMAC, Ed25519 sign/verify, AEAD encrypt/decrypt, X25519 ECDH |
| Crypto Tests | `crypto/tests/test_crypto.py` | Unit tests (RFC 4231, RFC 8032, tamper tests) |
| Web Portal | `tls/` | nginx HTTPS portal with mTLS `/staff/` area |
| IPsec VPN | `ipsec/` | strongSwan IKEv2 site-to-site tunnel with certificate authentication |
| Authentication | `auth_protocols/` | Kerberos-style KDC, client and service (to be completed in M3) |
| Lab Environment | `lab/` | Docker Compose for 6-node isolated lab |

---

## Prerequisites
- Docker Engine / Docker Desktop (with WSL2 on Windows)
- OpenSSL 3.x
- Python 3.12+ with `cryptography` library
- Git

---

## Build & Run from Scratch

### 1. Prepare the Lab
```bash
cd lab
cp .env.example .env
# Edit .env: set GROUP_ID=05, GROUP_NUM=5
docker compose up -d --build
docker compose ps