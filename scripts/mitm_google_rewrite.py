"""
Scoped mitmproxy addon for Google Antigravity eligibility diagnostics & rewrite.

Always launch mitmdump with --allow-hosts so ONLY the target Google eligibility
domains are decrypted and all other HTTPS traffic passes through untouched:

  mitmdump \
    --listen-host 0.0.0.0 --listen-port 8080 \
    --mode upstream:http://127.0.0.1:7890 \
    --allow-hosts '(^|.*[.])(aicode|.*cloudcode-pa)[.]googleapis[.]com(:[0-9]+)?$' \
    --ignore-hosts 'jetski-webchannel[.]googleapis[.]com' \
    --scripts mitm_google_rewrite.py

Note: This rewrite handles loadCodeAssist ineligibleTiers and aicode 403 fallback.
It CANNOT bypass streamGenerateContent HTTP 400 caused by a dirty exit IP; pair
this layer with a Google-clean exit verified by probe_google_exit.py.
"""
import base64
import json
import os
import time
from mitmproxy import http

CAP_DIR = os.environ.get("MITM_CAP_DIR", os.path.expanduser("~/google-mitm-cap"))
os.makedirs(CAP_DIR, exist_ok=True)


def _log(line: str) -> None:
    with open(os.path.join(CAP_DIR, "traffic.log"), "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _save(name: str, data) -> None:
    with open(os.path.join(CAP_DIR, name), "wb") as f:
        f.write(data if isinstance(data, bytes) else str(data).encode("utf-8"))


def _dump_req(flow: http.HTTPFlow, filename: str) -> None:
    try:
        payload = {
            "method": flow.request.method,
            "scheme": flow.request.scheme,
            "host": flow.request.host,
            "port": flow.request.port,
            "path": flow.request.path,
            "headers": dict(flow.request.headers),
            "body_b64": base64.b64encode(flow.request.content or b"").decode("ascii"),
        }
        _save(filename, json.dumps(payload, ensure_ascii=False))
    except Exception as e:
        _log(f"dump-err {filename}: {e}")


def request(flow: http.HTTPFlow) -> None:
    host = flow.request.host
    path = flow.request.path
    if "aicode.googleapis.com" in host:
        _log(f"{time.strftime('%H:%M:%S')} REQ {host}{path[:100]}")
        _dump_req(flow, "fetchconfig_req.json")


def response(flow: http.HTTPFlow) -> None:
    if flow.response is None:
        return
    host = flow.request.host
    path = flow.request.path
    code = flow.response.status_code
    _log(f"{time.strftime('%H:%M:%S')} RESP {code} {host}{path[:80]}")

    if "loadCodeAssist" in path:
        try:
            data = json.loads(flow.response.content)
            changed = False
            for k in ("ineligibleTiers", "ineligible_tiers"):
                if data.get(k):
                    data.pop(k, None)
                    changed = True
            tiers = data.get("allowedTiers") or data.get("allowed_tiers") or []
            cur = data.get("currentTier") or data.get("current_tier")
            if not cur and tiers:
                tier = dict(tiers[0])
                tier.pop("isDefault", None)
                tier.pop("is_default", None)
                data["currentTier"] = tier
                changed = True
            if data.get("eligible") is False:
                data["eligible"] = True
                changed = True
            if data.get("isIneligible") is True:
                data["isIneligible"] = False
                changed = True
            if changed:
                flow.response.set_text(json.dumps(data))
                _log("REWROTE loadCodeAssist")
        except Exception as e:
            _log(f"rewrite-err loadCodeAssist: {e}")

    if "aicode.googleapis.com" in host and code == 403:
        flow.response.status_code = 200
        flow.response.headers["content-type"] = "application/json"
        flow.response.set_text(json.dumps({"config": {}, "features": {}}))
        _log("REWROTE aicode 403 -> 200")
