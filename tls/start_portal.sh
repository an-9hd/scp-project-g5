#!/bin/bash
# Run inside web-hq. Run again after every revocation.
set -euo pipefail
P=/work/pki
mkdir -p /etc/nginx/pki /var/www/portal/crl
cat $P/certs/portal/portal.crt $P/issuing/issuing.crt > /etc/nginx/pki/fullchain.crt
cat $P/issuing/issuing.crt $P/root/root.crt > /etc/nginx/pki/ca-chain.crt
cat $P/crl/issuing.crl $P/crl/root.crl > /etc/nginx/pki/crl-chain.pem
cp /work/tls/html/*.html /var/www/portal/
cp $P/crl/*.crl /var/www/portal/crl/
rm -f /etc/nginx/sites-enabled/default
cp /work/tls/nginx/portal.conf /etc/nginx/conf.d/portal.conf
nginx -t
if pgrep -x nginx >/dev/null; then nginx -s reload; else nginx; fi
