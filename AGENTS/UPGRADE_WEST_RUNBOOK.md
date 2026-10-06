# Pre-Upgrade Plan & Post-Upgrade Runbook — hopugop-com (west)

Node: **west** (`hopugop-com.tail8db503.ts.net`, user `gui`, Ubuntu 24.04 today).
Purpose: capture a baseline before the upgrade, prevent the east-style IPv6
collapse from recurring, and fast-fix if it does. Written 2026-10-06, after the
east (`east-hopugop-com`) incident.

## Why this exists (the east incident, condensed)

`east.hopugop.com` was "upgraded to 26.04" and IPv6 then appeared dead (merino
SOCKS proxy timed out on every v6-first domain like `thepiratebay.org`).

What actually happened, root cause last:

1. East's upgrade was effectively a **re-image**: the virtualization fabric
   rewrote `/etc/netplan/99-virt-eth0.yaml` (mtime = provision time) and eth0
   switched from static/ifupdown to **netplan + systemd-networkd**.
2. networkd's userspace RA client then **SLAAC'd** an EUI-64 address derived
   from east's MAC (`2607:f130:e080:1:216:3eff:fe05:e402`) into the **shared
   /64** `2607:f130:e080:1::/64`. That address is not routed for this VM — the
   router answers NDP for it but never forwards unicast (collision/blacklist in
   the shared prefix). Trace evidence: the gateway repeatedly neighbor-solicits
   that address and silently drops unicast for it.
3. RFC 6724 source selection made the kernel pick that broken SLAAC address as
   the source for **all** outbound IPv6 (visible in `ip -6 route get`: `src
   ...fe05:e402`), so every ping/`connect()` black-holed even though the three
   **static** fabric addresses worked perfectly (`ping6 -I <static> internet OK`).
4. Bus factor: `dockerd` toggles `net.ipv6.conf.eth0.disable_ipv6` to 1 at boot,
   fighting networkd (`Foreign process 'dockerd' changed sysctl ...`). Did not
   cause this outage, but it is noise to watch.
5. A second, independent fault: merino's connect loop hung on a blackholed first
   address. Fixed with happy-eyeballs racing (commit `9a18df4`) and a concurrent
   stagger so a 20-address answer can't exhaust the connect budget (commit
   `0404baf`). Both fixes are deployed to east **and** west.

**East's fix** = stop SLAAC-ing in the shared /64: `accept-ra: no` in the
netplan `eth0` block (backup kept at `/etc/netplan/99-virt-eth0.yaml.bak-2026-09-30`).

## West's current (safe) state — preserve it

- eth0 is **ifupdown-managed** (`/etc/network/interfaces`): static v4 + static
  v6, `accept_ra 0`, secondary v6 added via `up ifconfig ... inet6 add`.
- Kernel cmdline has **`netcfg/do_not_use_netplan=true`** — netplan is present
  but inert; `networkctl` shows eth0 `unmanaged`.
- **No SLAAC address exists** (autoconf=0, accept_ra=0). This is the guard.
- Same root UUID (`e43301d7-…`) as east's pre-upgrade disk → east and west are
  clones of the same image; east's reimage replaced its disk and fabric config.

## BEFORE the upgrade — agent checklist

1. **Confirm SSH** as `gui`. Symptom seen on this fleet: *intermittent*
   `Permission denied (publickey)` where the server **accepts the key
   signature** then denies → retry; if persistent, check server side:
   `passwd -S gui`, `chage -l gui`, `pam_faillock --user gui`, and
   `tail /var/log/auth.log | grep -E 'gui|sshd'`. (The `gui` account was
   locked/unlocked once during this incident.)
2. **Collect the baseline** (read-only, ~1 min):
   ```bash
   # stage the collector into gui's home (NOT /tmp — it may be wiped by the
   # upgrade); it is already staged at /home/gui/upgrade-baseline/ if you
   # accepted the 2026-10-06 snapshot.
   scp AGENTS/collect-upgrade-baseline.sh hopugop-com:/home/gui/upgrade-baseline/
   ssh hopugop-com 'bash /home/gui/upgrade-baseline/collect-upgrade-baseline.sh'
   scp -r hopugop-com:/home/gui/upgrade-baseline ./ansible/baselines/
   ```
   The tarball includes: network manager type + configs (ifupdown/netplan/NM),
   ipv4/v6 addresses + routes + `route get` source preference, IPv6 sysctls,
   DNS, fabric/cloud-init data, docker config, sshd config + gui account state,
   merino binary hashes + unit, listeners, and **per-address v6 health probes**.
   Root-only files (auth.log, `passwd -S gui`, cloud-init instance data) are
   attempted via `sudo -n` and skipped with a note when there's no passwordless
   sudo.
3. **Record the guard state** explicitly (should be as above):
   `cat /proc/sys/net/ipv6/conf/eth0/autoconf` → `0`,
   `accept_ra` → `0`, and **no global SLAAC address** on eth0.
4. **Determine the upgrade type** — this decides the risk:
   - `apt do-release-upgrade` → **low risk**: `/etc/network/interfaces` is not
     touched by release upgrades; netplan stays inert.
   - full re-image / restore / new disk (what happened on east) → **high risk**:
     the fabric will likely write `99-virt-eth0.yaml` and eth0 may move to
     networkd. Check: `ls -la /etc/netplan`, mtime of os-release, presence of
     `/var/log/installer`, `journalctl --list-boots` (boot ids changing with new
     disk).
5. **Snap the merino artifacts**: `sha256sum ~/merino ~/proxy/merino/merino`
   and the user unit `~/.config/systemd/user/merino-proxy.service` (file path
   matters: service runs `~/proxy/merino/merino`).
   > **Baseline note (2026-10-06):** west is *not* running the playbook build
   > anymore. The live process is `0161b583…` with CLI extras (`--stats-addr
   > hopugop-com…:9090`, started Oct 4) and there is an additional
   > **containerized** merino (`tini` → `/usr/local/bin/merino --no-auth --ip
   > 0.0.0.0`, listening on 1080). Preserve exactly this as the post-upgrade
   > target — do **not** assume the repo/playbook binary (`3189604b…`) is the
   > intended one. The collector records all of it in `merino.txt`.

## Prevention — how to stop this class of bug at all

**Guest side (safe on either stack):**
- Keep ifupdown static config / **do not let eth0 move to networkd** unless you
  re-assert the guard. If the upgrade/baseline shows netplan now manages eth0,
  drop the guard override `AGENTS/apply-slaac-guard.sh --apply`. The override
  file is named `99zz-eth0-stable.yaml` so it **sorts after** any fabric
  `99-virt-eth0.yaml` and survives fabric rewrites (`z` > `-`).
- Pin kernel-level via `/etc/sysctl.d/99-ipv6-stable.conf` (written by the same
  script): `accept_ra=0`, `autoconf=0`, `disable_ipv6=0` on eth0/all/default.
  Note: networkd's userspace RA client is the real SLAAC driver, so the
  netplan `accept-ra: no` is the authoritative switch where networkd manages
  the link.
- Do NOT pre-apply netplan on the currently-working ifupdown host — handing
  eth0 to networkd on a live box is riskier than the bug it prevents. Guard
  after the upgrade if the fabric switched modes.

**Network / fabric side (the true root cause):**
- The EUI-64 SLAAC address derived from east's MAC (`…:216:3eff:fe05:e402`) is
  unroutable in the shared `2607:f130:e080:1::/64`. Ask the operator:
  1. Is that address leased/reserved/duplicated (a ghost VM cloned with the same
     MAC would derive the same EUI-64 address)?
  2. Turn off autoconfig for that /64 (M/O flags off), or give each VM its own
     routed prefix, or continue binding v6 statically per VM as the fabric
     already does for the three static addresses.
  3. Make the injected `99-virt-eth0.yaml` deterministic / don't regenerate it
     on every provision, so guest-side edits persist.

**Proxy side (already shipped):**
- merino now races every resolved address with a *concurrent* 250 ms stagger; a
  single blackholed address can no longer kill a request (`9a18df4`+
  `0404baf`, deployed to both hosts, byte-identical `3189604b…`).
- Deploy playbook fixed to write `~/proxy/merino/merino` (the path ExecStart
  actually uses) and stop/start around the copy.

## AFTER the upgrade — expedited fast-fix runbook

Work in this order. Most steps wrap the two scripts.

1. **Reconnect** (retry on the intermittent denial; account-lock check from step
   B1). Note the upgrade may have rotated SSH host keys: accept new ones after
   verifying against the baseline/off-band source.
2. **Diff against baseline** — what changed in the network layer:
   ```bash
   ls -la /etc/netplan; cat /etc/netplan/* 2>/dev/null
   cat /proc/cmdline                       # netcfg/do_not_use_netplan gone?
   networkctl status eth0                  # "unmanaged" -> "configured"?
   ip -6 addr show dev eth0                # any *new* SLAAC (mngtmpaddr) global addr?
   ip -6 route get 2606:4700:7::a29f:8906  # src = suspicious new SLAAC?
   ```
3. **Symptom recognition** (identical to east): v4 fine, ALL v6 unicast dead,
   but NDP/RA/multicast alive, and a fresh SLAAC address exists that is not in
   the baseline. `ping6 -I <that addr>` fails while `ping6 -I <static>` works.
4. **Fast fix** — run the guard (covers both ifupdown and netplan modes;
   dry-run first). **`--apply` needs root** (west's `gui` has no passwordless
   sudo), so run it from the console, as root, or get sudo granted first:
   ```bash
   # dry-run works unprivileged:
   ssh hopugop-com 'bash -s -- --dry-run' < AGENTS/apply-slaac-guard.sh
   # apply requires root:
   ssh hopugop-com 'sudo bash -s -- --apply' < AGENTS/apply-slaac-guard.sh
   ```
   If netplan manages eth0 it writes + applies `99zz-eth0-stable.yaml`
   (`accept-ra: no`), removes reliance on the RA route, and verifies per-address
   reachability; it also pins the kernel sysctls and prints what it changed.
   If eth0 is still ifupdown, it verifies `accept_ra 0` + statics and leaves
   netplan alone (no-op, which is the point).
5. **Remove / quarantine the bad SLAAC address** if it lingers after `netplan
   apply`:
   ```bash
   sudo ip -6 addr del <bad-eui64-addr>/64 dev eth0
   ```
6. **Restore merino** to the **baseline / intended state** (not necessarily the
   repo build — see the baseline note in step B5; capture both the user-unit
   binary at `~/proxy/merino/merino` and any containerized instance). If the
   unit binary was clobbered, restore it from the baseline hash and restart:
   ```bash
   ssh hopugop-com 'systemctl --user stop merino-proxy && cp <baseline-binary> ~/proxy/merino/merino && chmod 0755 ~/proxy/merino/merino && systemctl --user start merino-proxy'
   ```
   Recreate the containerized instance from its original container config if
   the upgrade dropped it.
7. **End-to-end verification** (the exact regressions from the incident):
   ```bash
   # IPv6 source selection sane + reachable
   ssh hopugop-com 'ping6 -c2 2001:4860:4860::8888'          # no -I: default src works
   ssh hopugop-com 'ip -6 route get 2606:4700:7::a29f:8906'  # src = a static addr
   # proxy egress, incl. multi-address + v6-first domains
   curl -sS -x socks5h://100.67.150.79:1080 -o /dev/null -w '%{http_code}\n' https://thepiratebay.org
   curl -sS -x socks5h://100.67.150.79:1080 -o /dev/null -w '%{http_code}\n' https://hugh.cdn.rumble.cloud/...
   ```
8. **Re-run the baseline collector** → produces the post-upgrade snapshot; keep
   both side by side for the record. The collector + guard scripts are staged on
   the node at `/home/gui/upgrade-baseline/` (and mirrored in this repo), so you
   can run them right after the upgrade without re-uploading.

## Files

- `AGENTS/collect-upgrade-baseline.sh` — pre-upgrade snapshot / post-upgrade
  verify.
- `AGENTS/apply-slaac-guard.sh` — idempotent guard (dry-run by default).
- `ansible/deploy.yml` — fixed merino deploy (local, git-ignored).