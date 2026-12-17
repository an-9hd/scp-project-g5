#!/bin/bash
# Builds the whole PKI from scratch.
# Usage: read -rs ROOT_PASS; export ROOT_PASS; bash build_pki.sh
set -euo pipefail
cd "$(dirname "$0")"
: "${ROOT_PASS:?set ROOT_PASS first (Root CA passphrase, never stored in a file)}"

rm -rf root issuing certs crl
mkdir -p root/private root/newcerts issuing/private issuing/newcerts issuing/csr crl certs
chmod 700 root/private issuing/private
touch root/index.txt issuing/index.txt
openssl rand -hex 16 > root/serial
openssl rand -hex 16 > issuing/serial
echo 01 > root/crlnumber
echo 01 > issuing/crlnumber

# Root CA (P-384, passphrase-protected)
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -aes-256-cbc -pass env:ROOT_PASS -out root/private/root.key
chmod 600 root/private/root.key
openssl req -new -x509 -key root/private/root.key -passin env:ROOT_PASS -config openssl_root.cnf \
  -extensions v3_root_ca -days 1825 -out root/root.crt

# Issuing CA, signed by the Root
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out issuing/private/issuing.key
chmod 600 issuing/private/issuing.key
openssl req -new -key issuing/private/issuing.key -subj "/O=AABU SCP/CN=AABU SCP Issuing CA g05" -out issuing/csr/issuing.csr
openssl ca -config openssl_root.cnf -passin env:ROOT_PASS -extensions v3_issuing_ca -days 730 -notext -batch \
  -in issuing/csr/issuing.csr -out issuing/issuing.crt
openssl ca -config openssl_root.cnf -passin env:ROOT_PASS -gencrl -out crl/root.crl

# End-entity certificates
bash issue.sh portal portal "DNS:portal.g05.scp.lab"
bash issue.sh gateway gw-hq "DNS:gw-hq.g05.scp.lab,IP:172.16.5.10"
bash issue.sh gateway gw-branch "DNS:gw-branch.g05.scp.lab,IP:172.16.5.20"
bash issue.sh client staff01 "email:staff01@g05.scp.lab"
bash issue.sh client staff02 "email:staff02@g05.scp.lab"
bash issue.sh client staff03 "email:staff03@g05.scp.lab"

# Revoke staff03 and publish the CRL
bash revoke.sh staff03

# Inventory of all certificates
{
echo "# Certificate inventory"; echo
echo "| Name | Serial | Subject | SAN | Issuer | Expires |"
echo "|---|---|---|---|---|---|"
for c in root/root.crt issuing/issuing.crt certs/*/*.crt; do
  ser=$(openssl x509 -in "$c" -noout -serial | cut -d= -f2)
  sub=$(openssl x509 -in "$c" -noout -subject | sed 's/^subject=//')
  iss=$(openssl x509 -in "$c" -noout -issuer | sed 's/^issuer=//')
  exp=$(openssl x509 -in "$c" -noout -enddate | cut -d= -f2)
  san=$(openssl x509 -in "$c" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr -d ' \n' || true)
  echo "| $(basename "$c" .crt) | $ser | $sub | ${san:--} | $iss | $exp |"
done
} > certs_inventory.md
echo "PKI build finished."
