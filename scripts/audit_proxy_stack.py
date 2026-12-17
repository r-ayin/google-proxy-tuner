#!/usr/bin/env python3
"""
Read-only full-stack network & proxy auditor for Clash/mihomo + Windows/WSL2.

Inspects:
  - Clash API mode, TUN MTU / GSO / IPv6 status, and selector groups
  - Environment proxy variables (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, NO_PROXY)
  - Multi-path HTTP/HTTPS probes (direct/TUN vs mixed-port vs MITM port)
  - SSL verification health through proxy ports (detecting unscoped MITM issues)

Makes ZERO modifications to configs, services, or node selections.
"""
import argparse
import json
import os
import platform
import subprocess
import sys
import time
import urllib.request


DEFAULT_TARGETS = [
    ("Google-204", "https://www.google.com/generate_204"),
    ("GoogleAPIs", "https://www.googleapis.com/discovery/v1/apis?fields=kind"),
    ("PKI-goog", "http://ocsp.pki.goog"),
    ("GitHub", "https://api.github.com/zen"),
]


def http_get_json(url: str, timeout: int = 4):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def probe_url(url: str, proxy: str | None, timeout: int = 6) -> str:
    handlers = []
    if proxy is None:
        handlers.append(urllib.request.ProxyHandler({}))
    else:
        p = proxy if "://" in proxy else f"http://{proxy}"
        handlers.append(urllib.request.ProxyHandler({"http": p, "https": p}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "google-proxy-tuner-audit/1.0"})
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            dt = time.monotonic() - t0
            return f"HTTP {resp.status} ({dt:.2f}s)"
    except urllib.error.HTTPError as e:
        dt = time.monotonic() - t0
        return f"HTTP {e.code} ({dt:.2f}s)"
    except Exception as e:
        dt = time.monotonic() - t0
        return f"ERR {type(e).__name__}: {str(e)[:60]} ({dt:.2f}s)"


def audit_clash(api: str):
    print("=== 1. Clash / mihomo Control Plane ===")
    try:
        ver = http_get_json(f"{api}/version")
        cfg = http_get_json(f"{api}/configs")
        tun = cfg.get("tun") or {}
        print(f"Version   : {ver}")
        print(f"Mode      : {cfg.get('mode')} | mixed-port={cfg.get('mixed-port')} | ipv6={cfg.get('ipv6')}")
        print(
            f"TUN       : enable={tun.get('enable')} device={tun.get('device')} "
            f"stack={tun.get('stack')} mtu={tun.get('mtu')} inet6={tun.get('inet6-address')}"
        )
        if cfg.get("mode") != "rule":
            print("  [WARN] Clash is not in 'rule' mode; domestic/direct services may be proxied.")
        if tun.get("enable") and tun.get("mtu") and int(tun["mtu"]) > 1500:
            print(f"  [WARN] TUN MTU={tun.get('mtu')} (>1500) can trigger WSL2 mirrored >3KB TCP blackholes.")
        if cfg.get("ipv6") is False and tun.get("inet6-address"):
            print("  [WARN] ipv6=false while tun.inet6-address is set; Windows dual-stack TUN may stall 5-14s.")

        proxies = (http_get_json(f"{api}/proxies") or {}).get("proxies") or {}
        print("Groups    :")
        for name, info in proxies.items():
            if info.get("type") in ("Selector", "URLTest", "Fallback", "LoadBalance"):
                print(f"  - [{name}] ({info.get('type')}) -> {info.get('now')}")
    except Exception as e:
        print(f"Clash API unreachable ({api}): {e}")


def audit_env():
    print("\n=== 2. Process Environment Proxy Variables ===")
    keys = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")
    for k in keys:
        v = os.environ.get(k)
        if v is not None:
            print(f"  {k}={v}")
            if k.lower() == "all_proxy" and v.lower().startswith("socks5://"):
                print("    [WARN] socks5:// ALL_PROXY can fail in Python httpx/aiohttp without socksio; prefer http:// on mixed-port.")


def audit_wsl_mtu():
    if platform.system().lower() != "linux":
        return
    print("\n=== 3. Linux / WSL Interface MTUs ===")
    try:
        out = subprocess.check_output(["ip", "-o", "link", "show"], text=True, timeout=5)
        for line in out.splitlines():
            if "state UP" in line or "eth5" in line:
                print(f"  {line.strip()[:120]}")
    except Exception as e:
        print(f"  Unable to inspect interfaces: {e}")


def audit_probes(mixed_port: int, mitm_port: int | None, extra_targets: list[str]):
    print("\n=== 4. Multi-Path Connectivity & SSL Probes ===")
    targets = list(DEFAULT_TARGETS)
    for idx, url in enumerate(extra_targets, 1):
        targets.append((f"Custom-{idx}", url))

    for name, url in targets:
        r_tun = probe_url(url, proxy=None)
        r_mix = probe_url(url, proxy=f"127.0.0.1:{mixed_port}")
        line = f"  {name:<12} | TUN={r_tun:<28} | :{mixed_port}={r_mix:<28}"
        if mitm_port:
            r_mitm = probe_url(url, proxy=f"127.0.0.1:{mitm_port}")
            line += f" | :{mitm_port}={r_mitm}"
        print(line)


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only audit of Clash + Google/Direct proxy stack.")
    ap.add_argument("--clash-api", default="http://127.0.0.1:9090", help="Clash controller API URL")
    ap.add_argument("--mixed-port", type=int, default=7890, help="Clash mixed-port")
    ap.add_argument("--mitm-port", type=int, default=None, help="Optional scoped MITM/forwarder port (e.g. 10802)")
    ap.add_argument("--target", action="append", default=[], help="Extra URL to probe (repeatable)")
    args = ap.parse_args()

    audit_clash(args.clash_api.rstrip("/"))
    audit_env()
    audit_wsl_mtu()
    audit_probes(args.mixed_port, args.mitm_port, args.target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
