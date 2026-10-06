#!/usr/bin/env bash
#
# apply-slaac-guard.sh — make a hopugop node immune to the east-style IPv6
# collapse: a shared-/64 EUI-64 SLAAC address that the network won't route,
# picked by the kernel as the source for ALL outbound IPv6.
#
# The guard is: never let eth0 autoconfigure IPv6. Keep only addresses the
# fabric/static config assigns. Idempotent; run as a sudo-capable user.
#
# The guard is idempotent; run as a sudo-capable user. A copy is staged on the
# node at /home/gui/upgrade-baseline/apply-slaac-guard.sh so it survives the
# reboot and can be run before re-uploading anything (keep this repo copy too).
#
# Usage:  sudo bash apply-slaac-guard.sh [--apply]
#
# Default is --dry-run: print what WOULD change and exit. Pass --apply to
# actually change. On a healthy host (like west today) the output is a no-op
# report; the script detects which stack manages eth0 and only acts safely.

set -u
MODE="${1:---dry-run}"

eth0_by_ifupdown() { grep -qE "^[[:space:]]*auto[[:space:]]+eth0" /etc/network/interfaces 2>/dev/null; }
eth0_by_netplan() { ls /etc/netplan/*.yaml >/dev/null 2>&1 && grep -qR -- "- eth0" /etc/netplan 2>/dev/null; }
eth0_by_networkd() { ls /run/systemd/network/*eth0* >/dev/null 2>&1; }

echo "== SLAAC guard for eth0 (mode: $MODE)"
if eth0_by_ifupdown; then
  echo "[ifupdown] eth0 is managed by /etc/network/interfaces (static, safe today)."
  echo "[ifupdown] verify accept_ra 0 + static v6 present:"
  grep -E "accept_ra|inet6|iface eth0" /etc/network/interfaces || true
  echo "[ifupdown] leave netplan untouched (adding it would hand eth0 to networkd)."
  SYSTEM_DROPIN_NEEDED="kernel sysctl pin: net.ipv6.conf.eth0.autoconf=0"
elif eth0_by_netplan || eth0_by_networkd; then
  echo "[netplan/networkd] eth0 is managed by netplan/systemd-networkd (the east-reimage situation)."
  OVERRIDE=/etc/netplan/99zz-eth0-stable.yaml
  if [ -f "$OVERRIDE" ] && grep -q "accept-ra: no" "$OVERRIDE"; then
    echo "[netplan] override already present and applied: $OVERRIDE"
  else
    echo "[netplan] will write override $OVERRIDE (sorts AFTER 99-virt-eth0.yaml so it survives fabric rewrites):"
    echo "    network: {version: 2, renderer: networkd, ethernets: {eth0: {accept-ra: no}}}"
    if [ "$MODE" = "--apply" ]; then
      cp -n /etc/netplan/99-virt-eth0.yaml "/etc/netplan/99-virt-eth0.yaml.bak-$(date +%F)" 2>/dev/null || true
      printf '%s\n' \
        "network:" \
        "  version: 2" \
        "  renderer: networkd" \
        "  ethernets:" \
        "    eth0:" \
        "      accept-ra: no" \
        > "$OVERRIDE"
      chmod 600 "$OVERRIDE"
      netplan generate && netplan apply
      echo "[netplan] applied."
    else
      echo "[netplan] DRY-RUN only; re-run with --apply to apply."
    fi
  fi
  SYSTEM_DROPIN_NEEDED="kernel sysctl pin + netplan override"
else
  echo "[?] cannot tell who manages eth0; inspect network-manager.txt from the baseline."
  echo "    candidates: /etc/network/interfaces, /etc/netplan/*, /run/systemd/network/*"
  exit 2
fi

# Kernel-level backstop: never accept RAs / never SLAAC, always keep v6 enabled.
CONF=/etc/sysctl.d/99-ipv6-stable.conf
if [ -f "$CONF" ]; then
  echo "[sysctl] pin already present: $CONF"
else
  echo "[sysctl] will write $CONF:"
  echo "    net.ipv6.conf.all.accept_ra=0"
  echo "    net.ipv6.conf.default.accept_ra=0"
  echo "    net.ipv6.conf.eth0.accept_ra=0"
  echo "    net.ipv6.conf.eth0.autoconf=0"
  echo "    net.ipv6.conf.eth0.disable_ipv6=0"
  if [ "$MODE" = "--apply" ]; then
    printf '%s\n' \
      "net.ipv6.conf.all.accept_ra=0" \
      "net.ipv6.conf.default.accept_ra=0" \
      "net.ipv6.conf.eth0.accept_ra=0" \
      "net.ipv6.conf.eth0.autoconf=0" \
      "net.ipv6.conf.eth0.disable_ipv6=0" \
      > "$CONF"
    sysctl --system >/dev/null 2>&1 || sysctl -p "$CONF"
    echo "[sysctl] applied."
  else
    echo "[sysctl] DRY-RUN only."
  fi
fi

# Verification: which addresses does the kernel PREFER now? (must not be SLAAC)
echo "== current global v6 on eth0 =="
ip -6 addr show dev eth0 | awk '/global/ {print "   ", $2}'
echo "== current route src preference =="
ip -6 route get 2606:4700:7::a29f:8906 2>&1 || true
echo "== per-address internet probe =="
GW6=$(ip -6 route show default 2>/dev/null | awk '/via/ {print $3; exit}')
for a in $(ip -6 addr show dev eth0 2>/dev/null | awk '/global/ {print $2}' | cut -d/ -f1); do
  r=$(ping6 -I "$a" -c1 -W2 2001:4860:4860::8888 >/dev/null 2>&1 && echo OK || echo FAIL)
  printf "   %-42s %s\n" "$a" "$r"
done