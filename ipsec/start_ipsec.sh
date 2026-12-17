#!/bin/bash
set -e
S=$(hostname)
P=/work/pki
cp $P/certs/$S/$S.crt /etc/swanctl/x509/
cp $P/certs/$S/$S.key /etc/swanctl/private/
cp $P/root/root.crt $P/issuing/issuing.crt /etc/swanctl/x509ca/
cp $P/crl/*.crl /etc/swanctl/x509crl/
cp /work/ipsec/$S/swanctl.conf /etc/swanctl/swanctl.conf
printf 'charon-systemd {\n filelog {\n  log {\n   path = /var/log/charon.log\n   default = 1\n   flush_line = yes\n  }\n }\n}\n' > /etc/strongswan.d/zz-log.conf
pkill -f charon-systemd || true
sleep 1
nohup /usr/sbin/charon-systemd >/dev/null 2>&1 &
sleep 2
swanctl --load-all