#!/bin/bash
# T8 (lab only): gw-hq must refuse a wrong certificate as gateway identity
# Usage inside gw-branch: bash t8_gateway_identity.sh staff|rogue
set -e
P=/work/pki
ID=gw-branch.g05.scp.lab
rm -f /etc/swanctl/x509/* /etc/swanctl/private/* /etc/swanctl/x509ca/rogue.crt

case "$1" in
  staff)
    cp $P/certs/staff01/staff01.crt /etc/swanctl/x509/test.crt
    cp $P/certs/staff01/staff01.key /etc/swanctl/private/test.key
    ;;
  rogue)
    D=$(mktemp -d)
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 1 \
      -subj "/O=AABU SCP/CN=AABU SCP Root CA g05" -keyout $D/ca.key -out $D/ca.crt
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
      -subj "/O=AABU SCP/CN=gw-branch" -keyout /etc/swanctl/private/test.key -out $D/gw.csr
    printf "subjectAltName=DNS:$ID\nkeyUsage=digitalSignature\n" > $D/ext
    openssl x509 -req -in $D/gw.csr -CA $D/ca.crt -CAkey $D/ca.key -CAcreateserial \
      -days 1 -extfile $D/ext -out /etc/swanctl/x509/test.crt
    cp $D/ca.crt /etc/swanctl/x509ca/rogue.crt
    ;;
  *) echo "usage: $0 staff|rogue"; exit 1 ;;
esac

cat > /etc/swanctl/swanctl.conf <<EOF
connections {
  site {
    version = 2
    local_addrs = 172.16.5.20
    remote_addrs = 172.16.5.10
    proposals = aes256gcm16-prfsha384-ecp384
    local {
      auth = pubkey
      certs = test.crt
      id = $ID
    }
    remote {
      auth = pubkey
      id = gw-hq.g05.scp.lab
    }
    children {
      lan {
        local_ts = 10.5.2.0/24
        remote_ts = 10.5.1.0/24
        esp_proposals = aes256gcm16-ecp384
      }
    }
  }
}
EOF

pkill charon-systemd || true
sleep 1
nohup /usr/sbin/charon-systemd >/dev/null 2>&1 &
sleep 2
swanctl --load-all
swanctl --initiate --child lan --timeout 15 || true
swanctl --list-sas