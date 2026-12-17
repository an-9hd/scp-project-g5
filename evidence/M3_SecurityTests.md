## Test T7 – WAN Tunnel Security Verification

| Field | Value |
|---|---|
| Test ID | T7 |
| Date | 17/12/2026 |
| Tester | Alanood |
| Steps | Captured traffic on the WAN bridge while running curl and ping from client-br. |
| Expected | Only IKE and ESP traffic, with no known plaintext. |
| Actual | Only IKE and ESP observed; HTTP packet count = 0. |
| Result | PASS |
| PCAP Evidence | evidence/pcaps/M3_tunnel_wan.pcap |
| Screenshot Evidence | evidence/screenshots/M3_T7_tunnel_wan.png |