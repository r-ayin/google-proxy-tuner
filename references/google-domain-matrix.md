# Google Full-Suite Domain Matrix & 3-Group Isolation Architecture

## 1. Three-Group Isolation Pattern (`mode: rule`)

Never put Google/OAuth apps, custom-port tunnels, and 429-rotating API clients into
the same Clash proxy group. Separate them cleanly:

| Proxy Group | Workload | Node Selection Policy | Why Isolated |
| :--- | :--- | :--- | :--- |
| **Google / Primary Overseas** (e.g. `Google-Overseas`) | Google full suite, Antigravity, Gemini, Claude, OpenAI, GitHub, sensitive accounts | **Locked** at index `0` to a verified `fetchConfig == 200` clean US exit | Prevents IP reputation drift, `400 User location is not supported`, and OAuth risk flags |
| **Tunnel / Relay** (e.g. `Tunnel-Relay`) | `frpc` (port `7000`), SSH (`22`), self-hosted overseas relays | Trojan / VMess / WireGuard nodes verified to allow non-standard ports (`tcpMux = true`) | Many SSR/shared relays block ports `7000`/`22`; never affected by other group changes |
| **Auto-Rotation** (e.g. `Auto-Rotation`) | 429/403 rate-limit rotating API shims | Broad healthy pool excluding blocked regions (e.g. HK/RU) and broken/timeout nodes | Free to rotate aggressively without ever touching Google or `frpc` long-lived tunnels |
| **`DIRECT` (Top-Pinned)** | LAN, Tailscale (`100.64.0.0/10`), domestic cloud/AI/IM, anti-bot sites | Direct local ISP | Prevents overseas CloudFront/WAF 403 blocks and eliminates unnecessary proxy latency |

---

## 2. Complete Google Ecosystem Domain List (Including Non-`"google"` Domains)

Relying only on `DOMAIN-SUFFIX,google.com` or `DOMAIN-KEYWORD,google` misses critical
Google infrastructure domains—most notably **`*.goog`** (`ocsp.pki.goog` / `crl.pki.goog`,
used by OS/browser/CLI TLS certificate revocation checks!).

Pin these at the top of `rules:` (so they also override legacy subscription rules like
`DOMAIN,dl.google.com,DIRECT` and `DOMAIN,mtalk.google.com,DIRECT`):

```yaml
# Core Google & Workspace / Drive / Chrome / Cloud / Antigravity
- "DOMAIN-SUFFIX,google.com,Google-Overseas"
- "DOMAIN-SUFFIX,googleapis.com,Google-Overseas"
- "DOMAIN-SUFFIX,googleusercontent.com,Google-Overseas"
- "DOMAIN-SUFFIX,googledrive.com,Google-Overseas"
- "DOMAIN-SUFFIX,gstatic.com,Google-Overseas"
- "DOMAIN-SUFFIX,gvt0.com,Google-Overseas"
- "DOMAIN-SUFFIX,gvt1.com,Google-Overseas"
- "DOMAIN-SUFFIX,gvt2.com,Google-Overseas"
- "DOMAIN-SUFFIX,gvt3.com,Google-Overseas"
- "DOMAIN-SUFFIX,ggpht.com,Google-Overseas"
- "DOMAIN-SUFFIX,withgoogle.com,Google-Overseas"
- "DOMAIN-SUFFIX,google.dev,Google-Overseas"
- "DOMAIN-SUFFIX,antigravity.google,Google-Overseas"
- "DOMAIN-KEYWORD,google,Google-Overseas"
- "DOMAIN-KEYWORD,antigravity,Google-Overseas"
- "DOMAIN-KEYWORD,jetski,Google-Overseas"

# Critical Google domains that DO NOT contain the substring "google"
- "DOMAIN-SUFFIX,goog,Google-Overseas"          # pki.goog (OCSP/CRL), cloud.goog, translate.goog
- "DOMAIN-SUFFIX,1e100.net,Google-Overseas"     # Google backbone / PTR infrastructure
- "DOMAIN-SUFFIX,g.co,Google-Overseas"          # Official Google shortlinks
- "DOMAIN-SUFFIX,goo.gl,Google-Overseas"        # Legacy shortlinks / Firebase dynamic links
- "DOMAIN-SUFFIX,ai.dev,Google-Overseas"        # Google AI Studio / Developer portal
- "DOMAIN-SUFFIX,pkg.dev,Google-Overseas"       # Google Cloud Artifact Registry
- "DOMAIN-SUFFIX,gcr.io,Google-Overseas"        # Google Container Registry
- "DOMAIN-SUFFIX,firebaseapp.com,Google-Overseas"
- "DOMAIN-SUFFIX,firebaseio.com,Google-Overseas"
- "DOMAIN-SUFFIX,web.app,Google-Overseas"
- "DOMAIN-SUFFIX,appspot.com,Google-Overseas"
- "DOMAIN-SUFFIX,gmail.com,Google-Overseas"
- "DOMAIN-SUFFIX,youtube.com,Google-Overseas"
- "DOMAIN-SUFFIX,youtu.be,Google-Overseas"
- "DOMAIN-SUFFIX,ytimg.com,Google-Overseas"
- "DOMAIN-SUFFIX,android.com,Google-Overseas"
- "DOMAIN-SUFFIX,chrome.com,Google-Overseas"
- "DOMAIN-SUFFIX,chromium.org,Google-Overseas"
- "DOMAIN-SUFFIX,deepmind.com,Google-Overseas"
- "DOMAIN-SUFFIX,recaptcha.net,Google-Overseas"
- "DOMAIN-SUFFIX,tensorflow.org,Google-Overseas"
- "DOMAIN-SUFFIX,tfhub.dev,Google-Overseas"
- "DOMAIN-SUFFIX,golang.org,Google-Overseas"
- "DOMAIN-SUFFIX,flutter.dev,Google-Overseas"
- "DOMAIN-SUFFIX,dart.dev,Google-Overseas"
- "DOMAIN-SUFFIX,pub.dev,Google-Overseas"
- "DOMAIN-SUFFIX,kaggle.com,Google-Overseas"
```

---

## 3. Recommended Top-Pinned `DIRECT` Block (Zero-DNS-Lookup Fast Path)

Pin RFC1918 private networks, CGNAT/Tailscale, your domestic servers, and domestic
anti-bot / IM / cloud services **above** overseas rules and well above `GEOIP,CN,DIRECT`
(avoiding unnecessary DNS resolution and Fake-IP mismatch):

```yaml
# Private LAN & Tailscale (no-resolve prevents DNS leakage/latency)
- "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"
- "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
- "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve"
- "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"
- "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"

# Example domestic / strict-WAF services (customize to your stack)
- "DOMAIN-SUFFIX,deepseek.com,DIRECT"
- "DOMAIN-SUFFIX,weixin.qq.com,DIRECT"
- "DOMAIN-SUFFIX,qq.com,DIRECT"
- "DOMAIN-SUFFIX,wechat.com,DIRECT"
- "DOMAIN-SUFFIX,servicewechat.com,DIRECT"
- "DOMAIN-SUFFIX,weixinbridge.com,DIRECT"
- "DOMAIN-SUFFIX,qpic.cn,DIRECT"
- "DOMAIN-SUFFIX,qlogo.cn,DIRECT"
- "DOMAIN-SUFFIX,feishu.cn,DIRECT"
- "DOMAIN-SUFFIX,feishucdn.com,DIRECT"
- "DOMAIN-SUFFIX,larkoffice.com,DIRECT"
- "DOMAIN-SUFFIX,larksuite.com,DIRECT"
- "DOMAIN-SUFFIX,xiaohongshu.com,DIRECT"
- "DOMAIN-SUFFIX,xhscdn.com,DIRECT"
- "DOMAIN-SUFFIX,aliyuncs.com,DIRECT"
- "DOMAIN-SUFFIX,aliyun.com,DIRECT"
- "DOMAIN-SUFFIX,bigmodel.cn,DIRECT"
- "DOMAIN-SUFFIX,zhipuai.cn,DIRECT"
- "DOMAIN-SUFFIX,moonshot.cn,DIRECT"
```

---

## 4. Windows + WSL2 Environment Variable Hygiene

- **Avoid `ALL_PROXY=socks5://...` in WSL shell profiles**: Clash `mixed-port` (`7890`)
  speaks both HTTP CONNECT and SOCKS5. Using `http://127.0.0.1:7890` avoids local DNS
  leakage and prevents Python `httpx`/`aiohttp` crashes when `socksio` is not installed.
- **Align `NO_PROXY` across Windows and WSL**:
  ```text
  localhost,127.0.0.1,::1,*.local,10.*,172.16.*,172.17.*,172.18.*,172.19.*,172.2*,172.30.*,172.31.*,192.168.*,100.*
  ```
  Append your self-hosted server IPs and high-frequency domestic domains (e.g.
  `*.deepseek.com,deepseek.com,*.feishu.cn,*.aliyun.com,*.aliyuncs.com`).
