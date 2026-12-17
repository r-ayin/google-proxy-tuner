---
name: google-proxy-tuner
description: >-
  Systematic audit, port architecture, testing, and stabilization workflow for
  routing Google full-suite applications (Antigravity IDE/CLI, Gemini API/Studio,
  Google Drive, Chrome/Workspace, YouTube, pki.goog) alongside domestic/direct
  services and WSL2 mirrored networking on Clash/mihomo (FlClash, Clash Verge,
  mihomo). Use when diagnosing Google region blocks (detected_location CN,
  LOCATION_NOT_ELIGIBLE, HTTP 400 User location is not supported, failure_kind=ineligible),
  WebChannel 81s disconnects, WSL2 mirrored TUN MTU/GSO >3KB blackholes, Windows
  dual-stack IPv6 TUN stalls (5-14s timeouts), MITM SSL verification failures in
  Python/curl, proxy port race conditions, or subscription-update config drift.
---

# Google Suite Proxy & Port Tuner

Battle-tested methodology for configuring, probing, and hardening network ports,
Clash/mihomo routing, WinTun/WSL2 mirrored interfaces, and scoped MITM layers so
Google full-suite apps, domestic/direct services, and background tunnels coexist
without interfering with each other.

## Non-Negotiable Principles

1. **Audit read-only first**: Never alter proxy ports, routing modes, or node
   selections before mapping active listeners, environment variables, systemd/PM2
   dependencies, and existing tuned chains.
2. **Never trust `ipinfo` or latency alone for Google exits**: A proxy node showing
   a US IP can still be flagged `detected_location: CN` by Google's internal GeoIP
   check (`HTTP 403 LOCATION_NOT_ELIGIBLE` or `HTTP 400 User location is not supported`).
   Always validate exits with the **dual criterion**: Google API reachable **and**
   native `fetchConfig` returning `HTTP 200` (bypassing MITM).
3. **Isolate conflicting workloads into dedicated proxy groups**:
   - **Google / Primary Overseas group**: Pinned (at list index `0` to survive
     `store-selected: false` restarts) and locked to a verified Google-clean exit.
   - **Tunnel / Relay group** (e.g. `frpc`, SSH, non-standard ports 7000/22):
     Isolated group using nodes that allow custom ports (many SSR relays block 7000/22).
   - **Auto-Rotation group** (e.g. 429 rate-limit shims): Completely isolated so
     automatic IP rotation never drifts Google/OAuth/sensitive sessions.
   - **Top-pinned `DIRECT` rules**: LAN, VPN/Tailscale (`100.64.0.0/10`), self-hosted
     servers, and strict domestic/anti-bot domains pinned above all catch-all rules
     under `mode: rule` (never `mode: global`).
4. **Scope any MITM layer strictly with `--allow-hosts` + `--ignore-hosts`**:
   - Only decrypt the exact Google eligibility endpoints that require rewriting;
     let all other HTTPS domains pass through as transparent TCP CONNECT tunnels
     so Windows Python `requests` (`certifi`) and native `curl.exe` (Schannel CRL)
     never break with SSL errors.
   - Always pass `--ignore-hosts 'jetski-webchannel[.]googleapis[.]com'` to prevent
     ~81s long-lived signaling disconnects.
   - Mask any legacy proxy service sharing the same local port to prevent boot-time
     port race conditions.
5. **Fix Windows + WSL2 Mirrored TUN blackholes at the root**:
   - Save `.wslconfig` as **UTF-8 without BOM** (a BOM silently breaks `[wsl2]`
     parsing and reverts to NAT).
   - Explicitly set `tun.mtu: 1500` and `tun.gso: false` in both runtime `config.yaml`
     and GUI preferences (prevents >2–3 KB TCP PMTU/GSO blackholes on WSL2 `eth5`).
   - When `ipv6: false`, remove `tun.inet6-address` to eliminate 5–14s Windows
     dual-stack IPv6 SYN blackhole stalls.
6. **Guard against subscription overwrites**: Managed Clash profiles overwrite custom
   groups, rules, and TUN MTU on refresh. Pair changes with an idempotent baseline
   guard timer that checks and heals drift under `mode: rule` (guarding the actual
   routing group, not an unused `GLOBAL` group).

---

## Step-by-Step Workflow

### Phase 1 — Read-Only Full-Stack Audit

Run the cross-environment auditor before making any changes:

```bash
python3 scripts/audit_proxy_stack.py \
  --clash-api http://127.0.0.1:9090 \
  --mixed-port 7890 \
  --mitm-port 10802
```

Verify and inventory:
- Clash mode (`rule`), TUN `mtu` (`1500`), `gso` (`false`), absence of fake `inet6-address`.
- Active proxy group selections and whether any legacy connections remain pinned to
  blocked/wrong regions.
- Local port listeners and potential boot-time port collisions (e.g., two services
  targeting the same local port, or a `disabled` service still pulled in by another
  unit's `Wants=`).
- Windows & WSL `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` alignment.
- Current Google exit eligibility via direct mixed-port probe (no MITM):

```bash
python3 scripts/probe_google_exit.py \
  --proxy 127.0.0.1:7890 \
  --req /path/to/fetchconfig_req.json
```

### Phase 2 — Find & Lock a Google-Clean Exit (If Needed)

If `probe_google_exit.py` returns `403 (loc=CN)` or fails, run the non-destructive
node sweeper against your Clash API (it automatically restores your original group
selection when finished):

```bash
CLASH_API=http://127.0.0.1:9090 \
MIXED_PORT=7890 \
TARGET_GROUP="Google" \
FETCHCONFIG_REQ=/path/to/fetchconfig_req.json \
bash scripts/sweep_clash_nodes.sh
```

Select a node that passes **both** `conn != 000` and `HTTP 200` native `fetchConfig`.
Never switch the Google group to an unverified node based solely on ping/delay.

### Phase 3 — Harden Port Chain & Scoped MITM (When Eligibility Rewrite Is Needed)

Consult [Channel Layering & Pitfalls](./references/channel-layering-and-pitfalls.md)
before changing any MITM or forwarding unit:
- Run `mitmdump` as `systemd Type=simple` (`Restart=always`), using template
  [google-mitm.service](./templates/systemd/google-mitm.service) with:
  - `--allow-hosts '(^|.*[.])(aicode|.*cloudcode-pa)[.]googleapis[.]com(:[0-9]+)?$'`
  - `--ignore-hosts 'jetski-webchannel[.]googleapis[.]com'`
  - `--scripts /path/to/mitm_google_rewrite.py`
- If self-updating desktop apps inherit a legacy user-level `HTTPS_PROXY` port,
  forward that port with [legacy-port-forward.service](./templates/systemd/legacy-port-forward.service)
  and `systemctl mask` any retired proxy daemon previously bound to that port.

### Phase 4 — Apply 3-Group Isolation, Full Google Domains & Anti-Drift Guard

1. Review [Google Domain Matrix & 3-Group Isolation](./references/google-domain-matrix.md)
   to verify coverage of non-`"google"` Google domains (`*.goog` / `pki.goog`,
   `1e100.net`, `g.co`, `goo.gl`, `ai.dev`, `pkg.dev`, `gcr.io`, `firebaseapp.com`,
   `web.app`, `flutter.dev`, `dart.dev`, `pub.dev`, `kaggle.com`) plus your domestic
   and self-hosted `DIRECT` rules.
2. Copy [baseline.example.json](./templates/baseline.example.json) to a local config
   file (keep personal IPs/node names local and out of version control), then run a
   dry-run check before applying:

```bash
python3 scripts/ensure_clash_baseline.py --spec /path/to/baseline.json --check
python3 scripts/ensure_clash_baseline.py --spec /path/to/baseline.json --force-reload
```

3. Install [clash-baseline-guard.service](./templates/systemd/clash-baseline-guard.service)
   and [clash-baseline-guard.timer](./templates/systemd/clash-baseline-guard.timer)
   so subscription updates or Clash restarts are healed automatically within 2 minutes.
4. Sync `tun.mtu: 1500` and `tun.gso: false` into the Clash GUI preferences file
   (e.g. FlClash `shared_preferences.json` -> `patchClashConfig.tun`).
5. Align Windows and WSL environment variables:
   - Keep `ALL_PROXY=http://127.0.0.1:7890` (avoid `socks5://` in WSL shell rc files,
     which breaks Python `httpx`/`aiohttp` when `socksio` is absent).
   - Ensure `NO_PROXY` covers `localhost,127.0.0.1,::1,*.local,10.*,172.16-31.*,192.168.*,100.*`
     plus your self-hosted IPs and domestic direct domains.

### Phase 5 — 7-Dimension Verification

Verify every dimension listed in [Verification Checklist](./references/verification-checklist.md)
before declaring completion:
1. Port race eliminated & scoped MITM passes both direct (`7890`) and MITM (`10802`) probes.
2. Proxy groups locked to their designated exits; zero stale connections on blocked nodes.
3. Windows Python `requests` & native `curl.exe` (without `--ssl-no-revoke`) succeed via proxy port.
4. Windows dual-stack TUN (`curl.exe --noproxy "*"` without `-4`) responds in `<1s` (no IPv6 stall) and WSL `eth5` reports `mtu 1500`.
5. Google full-suite (including `ocsp.pki.goog`) routes through the Google-clean exit.
6. Domestic & self-hosted endpoints hit `DIRECT` directly with low latency.
7. `ensure_clash_baseline.py --check` exits `0` (idempotent, zero drift).

## Reference Map

- [references/channel-layering-and-pitfalls.md](./references/channel-layering-and-pitfalls.md) — Channel layering diagnosis, 503 vs region block, 81s WebChannel drop, MTU/GSO blackhole, WinTun IPv6 stall, and MITM SSL pollution fixes.
- [references/google-domain-matrix.md](./references/google-domain-matrix.md) — Complete Google ecosystem domains (including non-`"google"` TLDs), 3-group separation architecture, and `DIRECT` ruleset patterns.
- [references/verification-checklist.md](./references/verification-checklist.md) — Copy-pasteable 7-dimension acceptance tests and rollback protocol.
