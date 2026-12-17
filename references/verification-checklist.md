# 7-Dimension Verification Checklist & Rollback Protocol

Run all 7 checks after applying changes. Every check must pass before considering the
proxy stack stabilized.

---

## Acceptance Matrix

| # | Dimension | Verification Command / Check | Pass Criteria |
| :- | :--- | :--- | :--- |
| **1** | **Port Race & Scoped MITM** | `ss -tulpn \| grep -E '8080\|10802'` + `python3 scripts/probe_google_exit.py --proxy 127.0.0.1:7890 --req <req>` + `--proxy 127.0.0.1:10802` | Legacy proxy unit is `masked`/`inactive`; `socat` exclusively owns `10802`; **both** `7890` (native) and `10802` (MITM) return `HTTP 200`; `jetski-webchannel` traffic count in MITM log is `0` |
| **2** | **3-Group Isolation & Clean Exit** | Query `GET http://127.0.0.1:9090/proxies` & `/connections` | Google group locked to verified clean US exit (at list index `0`); Tunnel group locked to custom-port Trojan/VMess node; Rotation group independent; zero stale connections stuck on blocked/HK nodes |
| **3** | **Windows CLI & Python SSL** | On Windows: `python -c "import requests; print(requests.get('https://api.github.com/zen', timeout=6).status_code)"` and `curl.exe -s -o NUL -w "%{http_code}\n" https://api.github.com/zen` (no `--ssl-no-revoke`) | Python returns `200` (zero `SSLCertVerificationError`); native `curl.exe` returns `200` (zero Schannel `000` CRL failure) |
| **4** | **TUN Dual-Stack & WSL MTU** | On Windows (without `-4`): `curl.exe --noproxy "*" -s -o NUL -w "%{http_code} %{time_total}s\n" https://www.google.com/generate_204`; inside WSL: `ip -d link show eth5 \| grep mtu` | Windows TUN responds `<1.5s` without IPv6 5–14s stall; WSL mirrored TUN interface reports `mtu 1500`; `tun.gso` is `false` |
| **5** | **Google Full-Suite Coverage** | Probe `www.google.com/generate_204`, `www.googleapis.com`, `ocsp.pki.goog`, `ai.dev`, `www.youtube.com` | All match the Google group; `ocsp.pki.goog` explicitly hits `DOMAIN-SUFFIX,goog` rather than falling through to `MATCH` |
| **6** | **Domestic & Self-Hosted Direct** | Probe domestic endpoints (e.g. `api.deepseek.com`, `open.feishu.cn`, `ilinkai.weixin.qq.com`) and SSH/TCP to domestic servers | All hit `DIRECT` in `/connections` with `<250ms` latency and local ISP egress IP |
| **7** | **Anti-Drift Baseline Guard** | `python3 scripts/ensure_clash_baseline.py --spec <baseline.json> --check` + `systemctl is-active clash-baseline-guard.timer` | Exit code `0` (`changed=False`), timer `active (waiting)` |

---

## Rollback Protocol

Before modifying any live file, create a timestamped backup sibling (`*.bak-YYYYMMDD-stable`):
- Clash runtime config & subscription profile: restore `.bak-*` and invoke:
  ```bash
  curl -X PUT "http://127.0.0.1:9090/configs?force=true" \
    -H "Content-Type: application/json" \
    -d '{"path":"<YOUR_CONFIG_PATH>"}'
  ```
- Systemd units (`google-mitm.service`, `legacy-port-forward.service`, `clash-baseline-guard.timer`): restore unit `.bak-*`, run `systemctl daemon-reload`, and restart the affected unit only.
- Shell profiles (`.bashrc`, `.zshrc`): restore `.bak-*`.
- Windows `NO_PROXY`: record the previous value from `[Environment]::GetEnvironmentVariable("NO_PROXY","User")` before editing.
