#!/usr/bin/env bash
#
# collect-upgrade-baseline.sh — snapshot of a hopugop node BEFORE an OS upgrade
#
# Run on the target host as the deploy user ("gui"); no sudo required — root-only
# files are read via `sudo -n` when available and annotated otherwise. Writes a
# timestamped, self-contained tarball of everything needed to (a) reproduce the
# working network state after the upgrade and (b) diagnose the east-style "IPv6
# looks dead after reimage" incident described in UPGRADE_WEST_RUNBOOK.md.
#
# Usage:
#   scp AGENTS/collect-upgrade-baseline.sh hopugop-com:/home/gui/upgrade-baseline/
#   ssh hopugop-com 'bash /home/gui/upgrade-baseline/collect-upgrade-baseline.sh'
#   scp -r hopugop-com:/home/gui/upgrade-baseline ./ansible/baselines/
#
# Keep copies in gui's home (or off-host) — NOT /tmp: an upgrade/reboot or a
# re-image can wipe /tmp (tmpfs or filesystem cleanup).
#
# Nothing here mutates the host; it only reads and archives.

set -u

# Best-effort read: prefer sudo -n (no prompt), fall back to plain read.
rd() { sudo -n cat "$1" 2>/dev/null || cat "$1" 2>/dev/null || echo "(unreadable: $1)"; }
try_sudo() { sudo -n "$@" 2>/dev/null || echo "(root-only step skipped: $*)"; }

OUT_ROOT="/home/gui/upgrade-baseline"
TS="$(date +%Y%m%d-%H%M%S)"
OUT="$OUT_ROOT/$TS"
mkdir -p "$OUT/configs"

echo "==> baseline will be collected in $OUT"

# ---- system ---------------------------------------------------------------
{
  echo "### os-release"; cat /etc/os-release
  echo; echo "### uname"; uname -a
  echo; echo "### installed kernels"; dpkg -l 2>/dev/null | awk '/linux-image/ {print $2, $3}'
  echo; echo "### hostname / uptime"; hostname; uptime
  echo; echo "### boot id list"; journalctl --list-boots --no-pager 2>/dev/null | tail -8
} > "$OUT/system.txt"

cat /proc/cmdline > "$OUT/kernel-cmdline.txt"

# ---- who manages the network ----------------------------------------------
{
  echo "### networkd units"; systemctl list-units --type=service --state=running --no-pager 2>/dev/null | grep -iE "network|netplan|cloud" || true
  echo; echo "### networkctl list"; networkctl list --no-pager 2>/dev/null
  echo; echo "### networkctl status eth0"; networkctl status eth0 --no-pager 2>/dev/null
  echo; echo "### ifupdown interfaces file"; rd /etc/network/interfaces
  echo; echo "### ifupdown interfaces.d"; for f in /etc/network/interfaces.d/*; do [ -f "$f" ] && { echo "-- $f --"; rd "$f"; }; done
  echo; echo "### netplan files"; ls -la /etc/netplan 2>/dev/null
  for f in /etc/netplan/*; do [ -f "$f" ] && { echo "-- $f --"; rd "$f"; }; done
  echo; echo "### NetworkManager"; ls /etc/NetworkManager/system-connections 2>/dev/null || true
  echo; echo "### network pkg versions"; dpkg -l 2>/dev/null | grep -iE "netplan|ifupdown|systemd-networkd " | awk '{print $2, $3}'
} > "$OUT/network-manager.txt"

# ---- ipv4 / ipv6 state ------------------------------------------------------
ip -4 addr show > "$OUT/ipv4-addr.txt" 2>&1
ip -4 route show > "$OUT/ipv4-route.txt" 2>&1
ip -6 addr show > "$OUT/ipv6-addr.txt" 2>&1
ip -6 route show > "$OUT/ipv6-route.txt" 2>&1
ip -6 route show default > "$OUT/ipv6-route-default.txt" 2>&1
ip -6 neigh show > "$OUT/ipv6-neigh.txt" 2>&1
{
  for d in 2606:4700:7::a29f:8906 2001:4860:4860::8888; do
    echo "### ip -6 route get $d"; ip -6 route get "$d" 2>&1
  done
} > "$OUT/ipv6-route-get.txt" 2>&1

# ---- ipv6 sysctls ----------------------------------------------------------
{
  echo "### net.ipv6.conf.* (distinct places)"
  for n in all default lo eth0 tailscale0 docker0 br-33bce6eb33f7; do
    for k in disable_ipv6 forwarding accept_ra autoconf accept_ra_defrtr use_tempaddr proxy_ndp; do
      v=$(cat "/proc/sys/net/ipv6/conf/$n/$k" 2>/dev/null)
      printf "%s.%s = %s\n" "$n" "$k" "$v"
    done
  done
  echo; echo "### all forwarding"; cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null
  sysctl -a 2>/dev/null | grep -E "^net\.ipv6\.(conf\.(all|default|eth0))" | sort
} > "$OUT/ipv6-sysctls.txt"

# ---- DNS -------------------------------------------------------------------
cp /etc/resolv.conf "$OUT/configs/resolv.conf" 2>/dev/null || true
resolvectl status --no-pager 2>/dev/null > "$OUT/dns-resolvectl.txt" || true

# ---- fabric / virt tooling -------------------------------------------------
{
  echo "### netplan dir"; ls -la /etc/netplan 2>/dev/null
  echo; echo "### cloud-init instance dir"; ls -la /var/lib/cloud/instance 2>/dev/null | head -20
  echo; echo "### cloud-init output (tail)"; try_sudo tail -40 /var/log/cloud-init-output.log
  echo; echo "### qemu/virt agent versions"; dpkg -l 2>/dev/null | grep -iE "qemu-guest|open-vm|cloud-guest|ubuntu-virt" | awk '{print $2, $3}'
} > "$OUT/fabric.txt"

# ---- docker (disable_ipv6 / forwarding sysctl interference) ---------------
{
  echo "### docker daemon.json"; rd /etc/docker/daemon.json; [ -s /etc/docker/daemon.json ] || echo "(none)"
  echo; echo "### docker networks"; docker network ls 2>/dev/null || true
  echo; echo "### networkd complaints about dockerd"; journalctl --no-pager -u systemd-networkd -b 0 2>/dev/null | grep -i "Foreign process.*dockerd" | head -10 || true
} > "$OUT/docker.txt"

# ---- ssh -------------------------------------------------------------------
{
  echo "### sshd_config"; rd /etc/ssh/sshd_config
  echo; echo "### sshd_config.d"; for f in /etc/ssh/sshd_config.d/*; do [ -f "$f" ] && { echo "-- $f --"; rd "$f"; }; done
  echo; echo "### gui account lock state"; try_sudo passwd -S gui; try_sudo chage -l gui | head -5
  echo; echo "### recent auth failures for gui"; try_sudo tail -30 /var/log/auth.log | grep -iE "ssh|gui|faillock" | tail -15
} > "$OUT/ssh-auth.txt"

# ---- merino proxy deployment ----------------------------------------------
{
  echo "### binary hashes"; sha256sum /home/gui/merino /home/gui/proxy/merino/merino 2>/dev/null || true
  echo; echo "### running process"; ps -ef | grep -E "[m]erino" | grep -v grep || true
  echo; echo "### user unit"; cat /home/gui/.config/systemd/user/merino-proxy.service 2>/dev/null || echo "(no user unit)"
  echo; echo "### service status"; systemctl --user --no-pager status merino-proxy 2>&1 | head -12 || true
} > "$OUT/merino.txt"

# ---- listeners -------------------------------------------------------------
ss -tlnp > "$OUT/listeners.txt" 2>&1
cp /etc/hosts "$OUT/configs/hosts" 2>/dev/null || true

# ---- connectivity health (short timeouts) ----------------------------------
GW4=$(ip -4 route show default 2>/dev/null | awk '/via/ {print $3; exit}')
GW6=$(ip -6 route show default 2>/dev/null | awk '/via/ {print $3; exit}')
{
  echo "### v4 gateway: $GW4"; ping -c2 -W2 "$GW4" 2>&1 | tail -2
  echo; echo "### v4 internet"; ping -c2 -W3 8.8.8.8 2>&1 | tail -2
  echo; echo "### v6 gateway: $GW6 (no -I)"; ping6 -c2 -W3 "$GW6" 2>&1 | tail -2
  echo; echo "### v6 per-address checks (source matters!)"
  for a in $(ip -6 addr show dev eth0 2>/dev/null | awk '/global/ {print $2}' | cut -d/ -f1); do
    g=$(ping6 -I "$a" -c1 -W2 "$GW6" >/dev/null 2>&1 && echo OK || echo FAIL)
    i=$(ping6 -I "$a" -c1 -W2 2001:4860:4860::8888 >/dev/null 2>&1 && echo OK || echo FAIL)
    printf "  %-40s gw=%s internet=%s\n" "$a" "$g" "$i"
  done
  echo; echo "### v6 multicast link probe"; ping6 -c1 -W2 ff02::1%eth0 2>&1 | tail -2
  echo; echo "### dns resolution"; getent ahosts thepiratebay.org 2>/dev/null | head -4
} > "$OUT/health.txt"

# ---- hashes of every config file captured ----------------------------------
find "$OUT/configs" -type f -exec sha256sum {} \; > "$OUT/config-hashes.txt"

# ---- archive ---------------------------------------------------------------
cd "$OUT_ROOT" || exit 1
tar czf "$TS.tgz" "$TS"
chown -R gui:gui "$OUT_ROOT" 2>/dev/null || true
echo "=============================================================="
echo "DONE. Baseline archive:  $OUT_ROOT/$TS.tgz"
echo "Copy it off the host before upgrading, e.g.:"
echo "  scp -r hopugop-com:$OUT_ROOT ./ansible/baselines/"
echo "=============================================================="