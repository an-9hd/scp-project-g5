#!/bin/bash
# Usage: gw_firewall.sh hq|branch
set -e
case "$1" in
  hq)     LOCAL=10.5.1.0/24; REMOTE=10.5.2.0/24; PEER=172.16.5.20 ;;
  branch) LOCAL=10.5.2.0/24; REMOTE=10.5.1.0/24; PEER=172.16.5.10 ;;
  *) echo "usage: $0 hq|branch"; exit 1 ;;
esac
WAN=$(ip route get $PEER | grep -o 'eth[0-9]' | head -n1)

iptables -P FORWARD DROP
iptables -F FORWARD
iptables -F INPUT
# LAN-to-LAN only through IPsec (fail-closed)
iptables -A FORWARD -s $LOCAL -d $REMOTE -m policy --dir out --pol ipsec -j ACCEPT
iptables -A FORWARD -s $REMOTE -d $LOCAL -m policy --dir in --pol ipsec -j ACCEPT
# WAN: only IKE and ESP
iptables -A INPUT -i $WAN -p udp -m multiport --dports 500,4500 -j ACCEPT
iptables -A INPUT -i $WAN -p esp -j ACCEPT
iptables -A INPUT -i $WAN -j DROP