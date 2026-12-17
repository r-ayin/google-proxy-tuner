#!/usr/bin/env python3
"""
Config-driven, idempotent Clash/mihomo baseline enforcer & anti-drift healer.

Prevents managed subscription refreshes or GUI restarts from wiping out:
  - mode: rule, ipv6: false
  - tun.mtu: 1500, tun.gso: false, and removal of fake tun.inet6-address
  - Role-separated proxy groups (Google/Overseas, Tunnel/Relay, Auto-Rotation)
  - Index-0 pinning of the verified Google-clean node (survives store-selected: false)
  - Top-pinned DIRECT and Google full-suite rules
  - Live runtime group locks via Clash 9090 API (under mode: rule, not GLOBAL)

Usage:
  python3 ensure_clash_baseline.py --spec baseline.json --check
  python3 ensure_clash_baseline.py --spec baseline.json --force-reload
"""
import argparse
import json
import os
import re
import shutil
import sys
import urllib.parse
import urllib.request
import yaml


def load_spec(path: str) -> dict:
    with open(path, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def build_rotation_nodes(proxy_names: list[str], rot_cfg: dict) -> list[str]:
    blocked_re = re.compile(rot_cfg.get("blocked_regex", r"^$"))
    prefer_first = rot_cfg.get("prefer_first") or []
    prefer_last = set(rot_cfg.get("prefer_last") or [])
    region_order = rot_cfg.get("region_order") or []

    def rank(name: str):
        if name in prefer_first:
            return (0, prefer_first.index(name), name)
        if name in prefer_last:
            return (len(region_order) + 2, 0, name)
        for idx, kw in enumerate(region_order, start=1):
            if kw in name:
                return (idx, 0, name)
        return (len(region_order) + 1, 0, name)

    filtered = [n for n in proxy_names if not blocked_re.search(n)]
    return sorted(filtered, key=rank)


def patch_yaml_file(path: str, spec: dict, is_runtime_config: bool, check_only: bool = False) -> bool:
    with open(path, "r", encoding="utf-8-sig") as f:
        raw = f.read()

    # Preserve leading comment headers such as #!MANAGED-CONFIG ...
    header_lines = []
    for line in raw.splitlines():
        if line.startswith("#") or line.strip() == "":
            header_lines.append(line)
        else:
            break
    header = ("\n".join(header_lines).rstrip() + "\n\n") if header_lines else ""

    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise RuntimeError(f"Invalid YAML root in {path}")

    changed = False
    desired_mode = spec.get("mode", "rule")
    if data.get("mode") != desired_mode:
        data["mode"] = desired_mode
        changed = True

    if is_runtime_config:
        if spec.get("ipv6") is not None and data.get("ipv6") is not spec["ipv6"]:
            data["ipv6"] = spec["ipv6"]
            changed = True

        desired_tun = spec.get("tun") or {}
        if desired_tun:
            tun = data.get("tun")
            if not isinstance(tun, dict):
                tun = {}
                data["tun"] = tun
                changed = True
            for k, v in desired_tun.items():
                if tun.get(k) != v:
                    tun[k] = v
                    changed = True
            if spec.get("remove_tun_inet6", True) and "inet6-address" in tun:
                del tun["inet6-address"]
                changed = True

    proxies = data.get("proxies") or []
    proxy_names = [p["name"] for p in proxies if isinstance(p, dict) and "name" in p]
    proxy_set = set(proxy_names)

    groups = data.get("proxy-groups") or []
    group_map = {g["name"]: g for g in groups if isinstance(g, dict) and "name" in g}

    # 1) Custom static select groups (e.g. Tunnel/Relay group)
    for gspec in spec.get("custom_groups") or []:
        gname = gspec["name"]
        candidates = [n for n in gspec.get("proxies", []) if n in ("DIRECT", "REJECT") or n in proxy_set]
        if not candidates:
            continue
        gtype = gspec.get("type", "select")
        if gname not in group_map:
            new_g = {"name": gname, "type": gtype, "proxies": candidates}
            groups.insert(0, new_g)
            group_map[gname] = new_g
            changed = True
        elif group_map[gname].get("proxies") != candidates or group_map[gname].get("type") != gtype:
            group_map[gname]["type"] = gtype
            group_map[gname]["proxies"] = candidates
            changed = True

    # 2) Optional isolated rotation group
    rot_cfg = spec.get("rotation_group")
    if rot_cfg and rot_cfg.get("name"):
        rname = rot_cfg["name"]
        oc_proxies = build_rotation_nodes(proxy_names, rot_cfg)
        if oc_proxies:
            if rname not in group_map:
                new_g = {"name": rname, "type": "select", "proxies": oc_proxies}
                groups.insert(min(1, len(groups)), new_g)
                group_map[rname] = new_g
                changed = True
            elif group_map[rname].get("proxies") != oc_proxies or group_map[rname].get("type") != "select":
                group_map[rname]["type"] = "select"
                group_map[rname]["proxies"] = oc_proxies
                changed = True

    # 3) Pin index-0 nodes & strip broken nodes from existing groups
    bad_nodes = set(spec.get("remove_nodes_from_groups") or [])
    pin_first = spec.get("pin_first_node") or {}
    for g in groups:
        if not isinstance(g, dict) or not isinstance(g.get("proxies"), list):
            continue
        gname = g.get("name", "")
        cur_list = list(g["proxies"])
        new_list = [n for n in cur_list if n not in bad_nodes]
        pinned = pin_first.get(gname)
        if pinned and pinned in proxy_set:
            new_list = [pinned] + [n for n in new_list if n != pinned]
        if new_list != cur_list:
            g["proxies"] = new_list
            changed = True

    data["proxy-groups"] = groups

    # 4) Top-pinned rules
    top_rules = list(spec.get("top_rules") or [])
    obsolete = set(spec.get("remove_rules") or [])
    if top_rules or obsolete:
        cur_rules = list(data.get("rules") or [])
        top_set = set(top_rules)
        rest = [r for r in cur_rules if r not in top_set and r not in obsolete]
        new_rules = top_rules + rest
        if new_rules != cur_rules:
            data["rules"] = new_rules
            changed = True

    if check_only or not changed:
        return changed

    bak = path + ".bak-baseline"
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
    dumped = yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=1000)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(header + dumped)
    return True


def api_req(api: str, method: str, path: str, body=None, timeout: int = 8):
    url = api.rstrip("/") + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def reload_and_enforce_runtime(spec: dict, force_reload: bool):
    api = spec.get("clash_api", "http://127.0.0.1:9090")
    reload_path = spec.get("reload_config_path")
    if force_reload and reload_path:
        api_req(api, "PUT", "/configs?force=true", {"path": reload_path}, timeout=12)

    for grp, target in (spec.get("lock_groups") or {}).items():
        enc = urllib.parse.quote(grp, safe="")
        try:
            _, raw = api_req(api, "GET", f"/proxies/{enc}")
            now = json.loads(raw).get("now")
            if now != target:
                api_req(api, "PUT", f"/proxies/{enc}", {"name": target})
                print(f"Locked [{grp}]: {now} -> {target}")
        except Exception as e:
            print(f"Warn locking [{grp}]: {e}", file=sys.stderr)

    close_re = spec.get("close_stale_chain_regex")
    if close_re:
        pat = re.compile(close_re)
        try:
            _, raw = api_req(api, "GET", "/connections")
            closed = 0
            for c in json.loads(raw).get("connections") or []:
                chains = " ".join(c.get("chains") or [])
                if pat.search(chains):
                    cid = urllib.parse.quote(c.get("id", ""), safe="")
                    api_req(api, "DELETE", f"/connections/{cid}")
                    closed += 1
            if closed:
                print(f"Closed {closed} stale connections matching /{close_re}/")
        except Exception as e:
            print(f"Warn closing stale connections: {e}", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser(description="Enforce and self-heal Clash/mihomo routing baseline.")
    ap.add_argument("--spec", required=True, help="Path to baseline JSON specification")
    ap.add_argument("--check", action="store_true", help="Check drift without modifying files or API")
    ap.add_argument("--force-reload", action="store_true", help="Force Clash /configs reload even if files unchanged")
    args = ap.parse_args()

    spec = load_spec(args.spec)
    cfg_path = spec["config_path"]
    prof_path = spec.get("profile_path")

    c_changed = patch_yaml_file(cfg_path, spec, is_runtime_config=True, check_only=args.check)
    p_changed = False
    if prof_path and os.path.exists(prof_path):
        p_changed = patch_yaml_file(prof_path, spec, is_runtime_config=False, check_only=args.check)

    print(f"config_changed={c_changed} profile_changed={p_changed}")
    if args.check:
        return 2 if (c_changed or p_changed) else 0

    reload_and_enforce_runtime(spec, force_reload=(c_changed or args.force_reload))
    return 0


if __name__ == "__main__":
    sys.exit(main())
