# google-proxy-tuner

An Agent Skill and practical toolkit for **auditing, testing, tuning, and stabilizing network ports and Clash/mihomo proxy routing for Google full-suite applications** (Antigravity IDE/CLI, Gemini API/Studio, Google Drive, Chrome/Workspace, YouTube, `pki.goog`) alongside domestic direct services, reverse tunnels (`frpc`), and WSL2 mirrored networking.

一套沉淀自真实多轮对照实验与排障实战的**谷歌全系列应用网络端口与代理调优通用 Agent Skill**（兼容 Antigravity / Claude Code / Codex / DSH 等支持 `SKILL.md` 的 Agent 框架）。

---

## Core Problems Solved / 核心解决的痛点

1. **Google Region Eligibility vs `ipinfo` Illusion (`detected_location: CN` / `HTTP 400 User location is not supported`)**
   - Dual-criterion exit probe (`scripts/probe_google_exit.py`) and non-destructive node sweeper (`scripts/sweep_clash_nodes.sh`) that verify **both** Google API reachability **and** native `aicode:fetchConfig == HTTP 200` (bypassing MITM).
2. **Role-Based 3-Group Isolation (`mode: rule`)**
   - Isolates **Google / Primary Overseas** (locked at index `0` to survive `store-selected: false`), **Tunnel / Relay** (`frpc`/SSH custom ports 7000/22 where many SSR relays fail), **Auto-Rotation** (429 rotators never drift Google/OAuth sessions), and top-pinned **`DIRECT`** rules (LAN, Tailscale `100.64.0.0/10`, domestic/anti-bot services).
3. **Scoped MITM Without Breaking Whole-Machine SSL**
   - Uses `mitmdump --allow-hosts` to intercept **only** target Google eligibility hosts while transparently tunneling all other HTTPS domains—eliminating Windows Python `requests` (`certifi`) `SSLCertVerificationError` and native `curl.exe` Schannel CRL `000` errors.
   - Uses `--ignore-hosts 'jetski-webchannel[.]googleapis[.]com'` to prevent ~81s long-lived WebChannel disconnects.
   - Eliminates boot-time port race conditions by masking retired proxy units.
4. **Windows + WSL2 Mirrored TUN Blackholes**
   - Fixes WSL2 `mirrored` mode >2–3 KB TCP PMTU/GSO blackholes (`tun.mtu: 1500`, `tun.gso: false`, UTF-8-no-BOM `.wslconfig`).
   - Fixes Windows dual-stack TUN 5–14s stalls by removing fake `tun.inet6-address` when `ipv6: false`.
5. **Complete Non-`"google"` Domain Coverage & Anti-Drift Self-Healing**
   - Explicitly pins easy-to-miss Google infrastructure domains (`*.goog` / `ocsp.pki.goog`, `1e100.net`, `g.co`, `ai.dev`, `pkg.dev`, `gcr.io`, `firebaseapp.com`, `flutter.dev`, `dart.dev`, `pub.dev`, `kaggle.com`).
   - Config-driven idempotent baseline guard (`scripts/ensure_clash_baseline.py` + 2-minute systemd timer) that automatically heals subscription-update overwrites.

---

## Architecture Overview / 参考拓扑

```mermaid
flowchart LR
    subgraph HOST["Host OS + WSL2 Mirrored (Shared 127.0.0.1)"]
        APP["Google Apps / Antigravity"] -->|"Legacy HTTPS_PROXY (:10802)"| FWD["socat Forwarder (:10802 -> :8080)"]
        CLI["Windows/WSL CLI (Python / curl / Git)"] -->|"Native TLS passthrough via --allow-hosts"| FWD
        FWD --> MITM["Scoped mitmdump (:8080)\n--allow-hosts cloudcode/aicode\n--ignore-hosts jetski-webchannel"]
        MITM -->|"upstream :7890"| CLASH["Clash / mihomo (:7890 / API :9090)\nmode: rule | TUN MTU=1500 | gso=false | no fake IPv6"]
        TUN["WinTun <-> WSL eth5 (MTU=1500)"] --> CLASH
    end

    CLASH -->|"Top-Pinned DIRECT"| DIRECT["LAN / Tailscale / Domestic Services"]
    CLASH -->|"Google-Overseas (index 0 locked)"| GEXIT["Google-Clean US Exit (fetchConfig 200)"]
    CLASH -->|"Tunnel-Relay (isolated)"| TEXIT["Custom-Port Trojan/VMess Relay (frpc :7000)"]
    CLASH -->|"Auto-Rotation (isolated)"| REXIT["429 Rotation Pool (never drifts Google)"]
```

---

## Installation / 安装方式

### Option 1: Install as a Global Agent Skill (Antigravity / Claude Code / Codex / DSH)

```bash
git clone https://github.com/r-ayin/google-proxy-tuner.git ~/.agents/skills/google-proxy-tuner
```

Or on Windows PowerShell:

```powershell
git clone https://github.com/r-ayin/google-proxy-tuner.git "$HOME\.agents\skills\google-proxy-tuner"
```

### Option 2: Direct CLI / Script Usage

```bash
# 1. Read-only full-stack audit
python3 scripts/audit_proxy_stack.py --clash-api http://127.0.0.1:9090 --mixed-port 7890

# 2. Verify whether current exit passes Google native fetchConfig HTTP 200
python3 scripts/probe_google_exit.py --proxy 127.0.0.1:7890 --req /path/to/fetchconfig_req.json

# 3. Copy & customize baseline spec, then check or enforce idempotently
cp templates/baseline.example.json baseline.local.json
python3 scripts/ensure_clash_baseline.py --spec baseline.local.json --check
python3 scripts/ensure_clash_baseline.py --spec baseline.local.json --force-reload
```

---

## Repository Structure

```text
google-proxy-tuner/
├── SKILL.md                                   # Agent Skill entrypoint & runbook
├── README.md                                  # Overview & installation
├── LICENSE                                    # MIT License
├── references/
│   ├── channel-layering-and-pitfalls.md       # 4-channel model & 7 real-world pitfalls
│   ├── google-domain-matrix.md                # Full Google domain coverage & 3-group architecture
│   └── verification-checklist.md              # 7-dimension acceptance matrix & rollback guide
├── scripts/
│   ├── audit_proxy_stack.py                   # Read-only full-stack auditor
│   ├── probe_google_exit.py                   # Dual-criterion Google exit eligibility probe
│   ├── sweep_clash_nodes.sh                   # Non-destructive Clash API node sweeper
│   ├── ensure_clash_baseline.py               # Config-driven anti-drift Clash baseline healer
│   └── mitm_google_rewrite.py                 # Scoped mitmproxy addon template
└── templates/
    ├── baseline.example.json                  # Generic baseline specification template
    ├── wslconfig.example                      # UTF-8-no-BOM .wslconfig template
    └── systemd/
        ├── google-mitm.service
        ├── legacy-port-forward.service
        ├── clash-baseline-guard.service
        └── clash-baseline-guard.timer
```

## Security & Privacy Notice

Keep your real `baseline.local.json` (containing local file paths, server IPs, and proxy node names) outside version control. `*.local.json` and `*.bak-*` are ignored by `.gitignore`.

## License

MIT
