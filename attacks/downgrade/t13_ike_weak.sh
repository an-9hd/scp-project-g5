#!/bin/bash
# T13.4: Weak IKE proposal must fail (run on gw-branch)
set -e

echo "=== T13.4: Weak IKE proposal test ==="

# Backup current config
cp /etc/swanctl/swanctl.conf /tmp/swanctl.conf.bak

# Write weak proposal config
cat > /etc/swanctl/swanctl.conf <<'EOF'
connections {
  site {
    version = 2
    local_addrs = 172.16.5.20
    remote_addrs = 172.16.5.10
    proposals = aes128-sha1-modp1024
    local {
      auth = pubkey
      certs = gw-branch.crt
      id = gw-branch.g05.scp.lab
    }
    remote {
      auth = pubkey
      id = gw-hq.g05.scp.lab
    }
    children {
      lan {
        local_ts = 10.5.2.0/24
        remote_ts = 10.5.1.0/24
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
swanctl --initiate --child lan --timeout 10 2>&1 || true

# Restore
cp /tmp/swanctl.conf.bak /etc/swanctl/swanctl.conf
pkill charon-systemd || true
sleep 1
nohup /usr/sbin/charon-systemd >/dev/null 2>&1 &
sleep 2
swanctl --load-all

echo "=== T13.4 done ==="