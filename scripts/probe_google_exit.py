#!/usr/bin/env python3
"""
Dual-criterion Google exit eligibility probe.

Verifies whether a proxy exit is genuinely accepted by Google's internal
geolocation layer (aicode:fetchConfig HTTP 200), rather than relying on
third-party ipinfo databases or simple ping latency.

Usage:
  python3 probe_google_exit.py --proxy 127.0.0.1:7890 --req /path/to/fetchconfig_req.json
  python3 probe_google_exit.py --proxy 127.0.0.1:7890 --token-file /path/to/token.txt

Exit codes:
  0 = HTTP 200 (Google-eligible clean exit)
  3 = HTTP 403 (region blocked / LOCATION_NOT_ELIGIBLE)
  1 = network or other HTTP error
"""
import argparse
import base64
import json
import sys
import urllib.error
import urllib.request


def build_from_capture(path: str):
    with open(path, "r", encoding="utf-8") as f:
        req = json.load(f)
    headers = {
        k: v
        for k, v in (req.get("headers") or {}).items()
        if k.lower() in ("authorization", "user-agent", "accept", "content-type")
    }
    body = base64.b64decode(req.get("body_b64", "")) if req.get("body_b64") else None
    url = f"{req['scheme']}://{req['host']}{req['path']}"
    return req.get("method", "GET"), url, headers, body


def build_from_token(token: str):
    return (
        "GET",
        "https://aicode.googleapis.com/v1alpha:fetchConfig",
        {
            "Authorization": f"Bearer {token}",
            "User-Agent": "antigravity/hub",
            "Accept": "application/json",
        },
        None,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Probe Google native exit eligibility through an HTTP proxy.")
    ap.add_argument("--proxy", required=True, help="HTTP proxy host:port (e.g. 127.0.0.1:7890)")
    ap.add_argument("--req", help="Captured fetchConfig request JSON file")
    ap.add_argument("--token-file", help="Path to file containing a Google OAuth Bearer token")
    ap.add_argument("--timeout", type=int, default=20, help="Request timeout in seconds (default: 20)")
    args = ap.parse_args()

    if args.req:
        method, url, headers, body = build_from_capture(args.req)
    elif args.token_file:
        with open(args.token_file, "r", encoding="utf-8") as f:
            token = f.read().strip()
        method, url, headers, body = build_from_token(token)
    else:
        print("Error: specify either --req or --token-file", file=sys.stderr)
        return 2

    proxy_url = args.proxy if "://" in args.proxy else f"http://{args.proxy}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"https": proxy_url, "http": proxy_url})
    )
    req = urllib.request.Request(url, data=body, method=method, headers=headers)

    try:
        with opener.open(req, timeout=args.timeout) as resp:
            txt = resp.read().decode("utf-8", "replace")
            snippet = txt[:120].replace("\n", " ")
            print(f"{args.proxy} HTTP {resp.status} {snippet}")
            return 0
    except urllib.error.HTTPError as e:
        txt = e.read().decode("utf-8", "replace")
        loc = ""
        try:
            payload = json.loads(txt)
            for detail in payload.get("error", {}).get("details", []):
                md = detail.get("metadata") or {}
                if "detected_location" in md:
                    loc = md["detected_location"]
        except Exception:
            pass
        detail_str = f"loc={loc}" if loc else txt[:120].replace("\n", " ")
        print(f"{args.proxy} HTTP {e.code} {detail_str}")
        return 3 if e.code == 403 else 1
    except Exception as e:
        print(f"{args.proxy} ERR {e!r}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
