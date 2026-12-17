# Channel Layering & Battle-Tested Pitfalls

When troubleshooting Google full-suite applications (especially Antigravity IDE/CLI,
Gemini API, Google Drive, Chrome) on Windows + WSL2 + Clash/mihomo, **different
subsystems fail for completely different reasons at the same time**. Always identify
the channel first before touching proxy settings.

---

## 1. Google / Antigravity 4-Channel Layering Model

| Channel | Traffic Pattern | Failure Symptom | Root Cause | Correct Fix |
| :--- | :--- | :--- | :--- | :--- |
| `cloudcode` `streamGenerateContent` | Short/streaming RPC | `HTTP 400 User location is not supported` | Exit IP classified as unsupported region by Google | Switch Google group to a node passing native `aicode:fetchConfig == 200` (MITM **cannot** bypass `streamGenerateContent` 400) |
| `cloudcode` `streamGenerateContent` | Short/streaming RPC | `HTTP 503 MODEL_CAPACITY_EXHAUSTED` | Google backend model queue saturation | Retry / switch model / start fresh session. **Do NOT change proxy settings.** |
| `loadCodeAssist` | One-time login eligibility RPC | `failure_kind=ineligible` after OAuth code exchange | Account/tier returns `ineligibleTiers` | Keep scoped MITM rewrite for `loadCodeAssist`; native `aicode 200` alone does **not** guarantee login passes |
| `aicode.googleapis.com` `fetchConfig` | Region & feature flag check | `HTTP 403 LOCATION_NOT_ELIGIBLE` (`detected_location: CN`) | Dirty exit IP GeoIP | Switch to verified clean exit (primary) + keep scoped rewrite as fallback |
| `jetski-webchannel.googleapis.com` | Long-lived signaling stream | Mobile/companion status offline; `WebChannel error callback 1` every ~81s | MITM layer periodically tears down long-lived HTTP/2 or WebChannel streams | Add `--ignore-hosts 'jetski-webchannel[.]googleapis[.]com'` so signaling bypasses MITM directly to upstream Clash |

---

## 2. Seven Real-World Pitfalls & Verified Root Fixes

### Pitfall A: Switching Google Nodes by Latency / `ipinfo` Alone
- **Symptom**: `ipinfo.io` reports `country: US` and ping is 200ms, yet Antigravity returns `HTTP 400 User location is not supported` or `aicode` returns `403 detected_location: CN`.
- **Root Cause**: Google maintains its own internal IP geolocation database. Many shared commercial/airport US nodes have been flagged as CN/unsupported due to high Chinese user density.
- **Fix**: Enforce the **dual-criterion probe** (`scripts/probe_google_exit.py` + `scripts/sweep_clash_nodes.sh`) bypassing MITM on the raw Clash mixed port (`7890`): a node is eligible **only** if `daily-cloudcode-pa.googleapis.com` is reachable **and** `aicode:fetchConfig` returns native `HTTP 200`.

### Pitfall B: `store-selected: false` Silently Drops Your Verified Google Node After Restart
- **Symptom**: Everything works after manual selection, then breaks mysteriously after rebooting Windows or restarting Clash.
- **Root Cause**: When Clash runs with `profile.store-selected: false`, every restart resets each `select` group to **index `0`** in its `proxies:` list. If index `0` is an unverified node (or a Hong Kong node), and your guard script only sets `/proxies/GLOBAL` while Clash runs in `mode: rule`, the Google group silently falls back to the wrong exit.
- **Fix**:
  1. Always place the verified Google-clean node at **index `0`** of the Google/Overseas proxy group in both `config.yaml` and the managed subscription profile.
  2. In `mode: rule`, guard the actual routing group (e.g. `PUT /proxies/<GoogleGroup>`), never `GLOBAL`.

### Pitfall C: Global MITM Decryption Breaks Python `requests` & Windows `curl.exe`
- **Symptom**: Setting a user-level `HTTPS_PROXY=http://127.0.0.1:<mitm_port>` (often needed so self-updating desktop apps don't bypass the rewrite layer) causes:
  - Python `requests` on Windows to crash with `SSLCertVerificationError: unable to get local issuer certificate` (because `certifi` ignores the Windows Root Certificate Store).
  - Windows native `curl.exe` to fail on **every** HTTPS site (even domestic direct sites) with `000` (because Windows Schannel enforces CRL revocation checks, and mitmproxy leaf certificates have no CRL unless `--ssl-no-revoke` is passed).
- **Fix**: Add `--allow-hosts` to `mitmdump` restricting TLS interception strictly to the exact target hostnames:
  ```text
  --allow-hosts '(^|.*[.])(aicode|.*cloudcode-pa)[.]googleapis[.]com(:[0-9]+)?$'
  --ignore-hosts 'jetski-webchannel[.]googleapis[.]com'
  ```
  All other domains automatically pass through as raw TCP CONNECT tunnels with original upstream TLS certificates intact—zero SSL errors in Python, `curl.exe`, Node, or Git.

### Pitfall D: Boot-Time Port Race Condition on Forwarded Proxy Port
- **Symptom**: Works for days, then fails completely after a WSL/OS reboot even though `socat` forwarding is enabled.
- **Root Cause**: A retired standalone proxy unit (disabled via `systemctl disable`) was still referenced in another active service's `Wants=` / `After=` directive. Systemd therefore started BOTH the retired proxy and the new `socat` forwarder on the same port at boot—whichever bound first won.
- **Fix**: Update dependent units' `Wants=` / `After=` to point to the active forwarder + MITM service, then `systemctl stop` and `systemctl mask` the retired unit.

### Pitfall E: WSL2 `mirrored` Mode + WinTun Default `MTU 9000` / GSO Blackhole
- **Symptom**: Small HTTP requests work inside WSL2, but any TCP stream larger than ~2–3 KB (`frpc` reverse tunnel responses, Playwright page loads, large SSH/SCP transfers, API payloads) stalls indefinitely or fails with `502 Bad Gateway`.
- **Root Cause**: With `networkingMode=mirrored` in `.wslconfig`, Windows mirrors the WinTun adapter into WSL2 (e.g. `eth5`). Mihomo defaults to `tun.mtu: 9000` with GSO enabled, creating a PMTU/GSO blackhole across the Hyper-V/WSL2 mirrored virtual switch boundary.
- **Fix**:
  1. Explicitly set `tun.mtu: 1500` and `tun.gso: false` in runtime `config.yaml` **and** in the GUI client's persistent patch config (e.g., FlClash `shared_preferences.json` -> `patchClashConfig.tun`).
  2. Ensure `.wslconfig` is saved as **UTF-8 without BOM**—a BOM breaks `[wsl2]` header parsing and silently reverts WSL2 to NAT mode.

### Pitfall F: Windows Dual-Stack TUN `inet6-address` 5–14 Second Stalls
- **Symptom**: Programs bypassing HTTP proxy (relying on TUN transparent routing) hang for 5–14 seconds before timing out or falling back, whereas forcing IPv4 (`curl -4`) succeeds in `0.1s–0.7s`.
- **Root Cause**: Clash has `ipv6: false`, yet `tun.inet6-address` (e.g. `fdfe:dcba:9876::1/126`) is still configured on the WinTun interface. Windows assigns the TUN IPv6 interface top route priority (`Metric=5`), causing Happy Eyeballs clients to attempt AAAA IPv6 connections into a dead-end sinkhole.
- **Fix**: When `ipv6: false`, remove `tun.inet6-address` from `config.yaml` and hot-reload Clash via `PUT /configs?force=true`.

### Pitfall G: Auto-Rotators & Subscription Updates Silently Corrupt Tuned Routing
- **Symptom**: Google/Upwork/OAuth IP suddenly jumps to random countries (or times out), or all custom rules & `mtu: 1500` vanish overnight.
- **Root Cause**:
  1. Rate-limit rotation shims (e.g. free-tier API proxies rotating on 429) target the shared overseas group instead of an isolated group.
  2. Managed Clash subscriptions overwrite the profile YAML on refresh, stripping custom groups, top-pinned rules, and `tun.mtu: 1500`.
- **Fix**:
  1. Isolate rotating workloads into a dedicated `select` group (e.g. `Rotation-Pool`).
  2. Run `scripts/ensure_clash_baseline.py` on a 2-minute systemd timer to detect and idempotently heal any subscription-update drift and lock critical groups.
