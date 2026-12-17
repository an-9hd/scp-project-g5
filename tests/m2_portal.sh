#!/bin/bash
# Run inside client-br after start_portal.sh
cd /work/pki
grep -q portal.g05 /etc/hosts || echo "10.5.1.10 portal.g05.scp.lab pki.g05.scp.lab" >> /etc/hosts
U=https://portal.g05.scp.lab
C="curl -si --cacert root/root.crt"
date
echo "== HTTP redirect"; curl -sI http://portal.g05.scp.lab/
echo "== public page";   $C $U/
echo "== no cert";       $C $U/staff/
for s in staff01 staff03; do echo "== $s"; $C --cert certs/$s/$s.crt --key certs/$s/$s.key $U/staff/; done
echo "== CRL download";  curl -s http://pki.g05.scp.lab/crl/issuing.crl | openssl crl -noout -nextupdate