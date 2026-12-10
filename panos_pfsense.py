#!/usr/bin/env python3
"""
panos_pfsense.py - a Palo Alto PAN-OS-style command line for pfSense.

    python panos_pfsense.py --host 192.168.1.1 --insecure
    python panos_pfsense.py --mock            (built-in lab firewall, no network)

Zones are pfSense interfaces (LAN, WAN, ...). Address objects are pfSense
aliases. Service objects are kept as pfSense port aliases. Security rules become
pfSense rules on the 'from' interface, above the GUI rules, followed by an
interzone-default deny. `commit` applies routes; rule and interface changes need
`commit confirmed <minutes>` and then `request commit confirm`. See README.md.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import getpass
import ipaddress
import re
import sys

import pfsense_core as core
from pfsense_core import CliError, arg, ask, custom, kw, parse_cidr, parse_ip, tag_of

VERSION = "0.1.0"
TAG_RE = re.compile(r"^\[pan (\S+) (\d+)\]\s?(?:to:(\S+))?\s?(.*)$")
DEFAULT_TAG = "[pan-default interzone]"
OTHER_TAG_RE = re.compile(r"^\[(ext|std)-acl ")
SVC_PREFIX = "[pan-svc "
BUILTIN_SERVICES = {"any": (None, None), "application-default": (None, None),
                    "service-http": ("tcp", "80"), "service-https": ("tcp", "443")}
ACTIONS = {"allow": "pass", "deny": "block", "drop": "block",
           "reset-client": "reject", "reset-server": "reject", "reset-both": "reject"}
LIST_ATTRS = ("from", "to", "source", "destination", "service", "application")


def tokenize(text):
    """PAN-style tokens: brackets and quoted strings are single tokens."""
    return re.findall(r'\[|\]|"[^"]*"?|[^\s\[\]"]+', text)


# --------------------------------------------------------------------------
# Model
# --------------------------------------------------------------------------

def zone_of(m, name):
    low = name.lower()
    for iid, it in m["interfaces"].items():
        if low in (str(iid).lower(), it["name"].lower(), it["hwif"].lower()):
            return iid
    return None


def zone_net(m, iid):
    it = m["interfaces"][iid]
    if it["typev4"] == "static" and it["ipaddr"] and it["subnet"]:
        return iid  # pfSense "<if> net"
    return None


def pan_model(live):
    m = {"interfaces": copy.deepcopy(live["interfaces"]),
         "gateways": copy.deepcopy(live["gateways"]),
         "aliases": live["aliases"], "routes": [], "rules": [], "services": {},
         "foreign": set()}
    seen = set()
    for i, r in enumerate(live["routes"]):
        base = re.sub(r"[^A-Za-z0-9_.-]+", "-", r.get("descr") or "").strip("-") or f"route-{i + 1}"
        name = base
        n = 2
        while name in seen:
            name, n = f"{base}-{n}", n + 1
        seen.add(name)
        g = live["gateways"].get(r["gateway"], {})
        m["routes"].append({"name": name, "network": r["network"], "gateway": r["gateway"],
                            "nexthop": g.get("gateway") if parse_ip(g.get("gateway") or "") else r["gateway"],
                            "descr": r.get("descr") or ""})
    for n, a in live["aliases"].items():
        d = a.get("descr") or ""
        if d.startswith(SVC_PREFIX) and a.get("type") == "port":
            proto = d[len(SVC_PREFIX):].split("]")[0]
            port = (a.get("address") or ["0"])[0].replace(":", "-")
            m["services"][n] = {"protocol": proto, "port": port}
    by_name = {}
    names = {iid: it["name"] for iid, it in m["interfaces"].items()}
    for r in live["rules"]:
        t = tag_of(r)
        if not t:
            continue
        if OTHER_TAG_RE.match(t):
            m["foreign"].update(r["interface"])
            continue
        mt = TAG_RE.match(r.get("descr") or "")
        if not mt:
            continue
        name, _, to, desc = mt.groups()
        rule = by_name.get(name)
        if rule is None:
            rule = {"name": name, "from": [], "to": [], "source": [], "destination": [],
                    "service": [], "application": ["any"], "action": "allow",
                    "log_end": False, "description": desc, "disabled": False}
            by_name[name] = rule
            m["rules"].append(rule)
        for iid in r["interface"]:
            _add(rule["from"], names.get(iid, iid))
        to_zone = to or "any"
        _add(rule["to"], to_zone)
        src = r.get("source") or "any"
        _add(rule["source"], src)
        dst = r.get("destination") or "any"
        to_iid = zone_of(m, to_zone) if to_zone != "any" else None
        _add(rule["destination"], "any" if to_iid and dst == to_iid else dst)
        proto, port = r.get("protocol"), r.get("destination_port")
        svc = "any"
        if port and port in m["services"]:
            svc = port
        elif proto == "tcp" and port == "80":
            svc = "service-http"
        elif proto == "tcp" and port == "443":
            svc = "service-https"
        elif proto or port:
            svc = f"{proto or 'any'}/{port or 'any'}"
        _add(rule["service"], svc)
        rule["action"] = {"pass": "allow", "block": "deny", "reject": "reset-both"}.get(r.get("type"), "deny")
        rule["log_end"] = bool(r.get("log"))
        rule["disabled"] = bool(r.get("disabled"))
    return m


def _add(lst, v):
    if v not in lst:
        lst.append(v)


def resolve_gateway(m, nexthop):
    ip = parse_ip(nexthop)
    if ip:
        for g in m["gateways"].values():
            if g["gateway"] == ip:
                return g["name"]
        for iid, it in m["interfaces"].items():
            pip = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
            pfx = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
            if pip and pfx and core.contains(ip, pip, pfx):
                name = "GW_" + ip.replace(".", "_")
                m["gateways"][name] = {"name": name, "interface": iid, "gateway": ip,
                                       "descr": "added by panos-pfsense"}
                return name
        raise CliError(f"Next hop {ip} is not on a connected network.")
    for g in m["gateways"]:
        if g.lower() == nexthop.lower():
            return g
    raise CliError(f"{nexthop} is not an address or a pfSense gateway name.")


def find_rule(m, name):
    for r in m["rules"]:
        if r["name"] == name:
            return r
    return None


def check_value(m, attr, v):
    if attr in ("from", "to"):
        if v == "any":
            if attr == "from":
                raise CliError("'from any' is not supported: a pfSense rule belongs to one "
                               "interface. List the zones instead.")
            return v
        iid = zone_of(m, v)
        if iid is None:
            raise CliError(f"{v} is not a zone. Zones are pfSense interfaces: "
                           + ", ".join(it["name"] for it in m["interfaces"].values()))
        return m["interfaces"][iid]["name"]
    if attr in ("source", "destination"):
        if v == "any" or parse_ip(v) or parse_cidr(v):
            return v
        if parse_cidr_loose(v):
            raise CliError(f"{v} has host bits set; use {parse_cidr_loose(v)}.")
        for n in m["aliases"]:
            if n.lower() == v.lower():
                return n
        raise CliError(f"{v} is not an address or an address object (pfSense alias).")
    if attr == "service":
        if v in BUILTIN_SERVICES or v in m["services"]:
            return v
        raise CliError(f"{v} is not a service. Use any, application-default, service-http, "
                       f"service-https, or one made with 'set service'.")
    if attr == "application":
        if v != "any":
            raise CliError("App-ID is not available on pfSense: only 'application any' works. "
                           "Use a service to match ports.")
        return v
    return v


def parse_cidr_loose(v):
    try:
        net = ipaddress.IPv4Network(v, strict=False)
        return str(net) if "/" in v else None
    except ValueError:
        return None


def apply_op(m, op):
    k = op["kind"]
    if k == "rule_set":
        r = find_rule(m, op["name"])
        if r is None:
            r = {"name": op["name"], "from": [], "to": [], "source": ["any"],
                 "destination": ["any"], "service": ["application-default"],
                 "application": ["any"], "action": "allow", "log_end": True,
                 "description": "", "disabled": False}
            m["rules"].append(r)
        for attr, val in op["attrs"]:
            if attr in LIST_ATTRS:
                vals = [check_value(m, attr, v) for v in (val if isinstance(val, list) else [val])]
                if isinstance(val, list) or vals == ["any"] or r[attr] in ([], ["any"], ["application-default"]):
                    r[attr] = vals
                else:
                    for v in vals:
                        _add(r[attr], v)
            elif attr == "action":
                r["action"] = val
            elif attr in ("log-end", "log-start"):
                r["log_end"] = val == "yes"
            elif attr == "disabled":
                r["disabled"] = val == "yes"
            elif attr == "description":
                r["description"] = val
    elif k == "rule_del":
        r = find_rule(m, op["name"])
        if r is None:
            raise CliError(f"No security rule named {op['name']}.")
        m["rules"].remove(r)
    elif k == "rule_move":
        r = find_rule(m, op["name"])
        if r is None:
            raise CliError(f"No security rule named {op['name']}.")
        m["rules"].remove(r)
        if op["where"] == "top":
            m["rules"].insert(0, r)
        elif op["where"] == "bottom":
            m["rules"].append(r)
        else:
            ref = find_rule(m, op["ref"])
            if ref is None:
                m["rules"].append(r)
                raise CliError(f"No security rule named {op['ref']}.")
            i = m["rules"].index(ref)
            m["rules"].insert(i if op["where"] == "before" else i + 1, r)
    elif k == "rule_rename":
        r = find_rule(m, op["name"])
        if r is None:
            raise CliError(f"No security rule named {op['name']}.")
        if find_rule(m, op["new"]):
            raise CliError(f"A rule named {op['new']} already exists.")
        r["name"] = op["new"]
    elif k == "route_set":
        rt = next((x for x in m["routes"] if x["name"] == op["name"]), None)
        if rt is None:
            rt = {"name": op["name"], "network": None, "gateway": None, "nexthop": None,
                  "descr": op["name"]}
            m["routes"].append(rt)
        rt["descr"] = op["name"]
        if op.get("destination"):
            rt["network"] = op["destination"]
        if op.get("nexthop"):
            rt["gateway"] = resolve_gateway(m, op["nexthop"])
            rt["nexthop"] = op["nexthop"]
    elif k == "route_del":
        rt = next((x for x in m["routes"] if x["name"] == op["name"]), None)
        if rt is None:
            raise CliError(f"No static route named {op['name']}.")
        m["routes"].remove(rt)
    elif k == "if_ip":
        it = m["interfaces"][op["iface"]]
        if it["typev4"] != "static":
            raise CliError(f"{it['name']} gets its address by {it['typev4']} in pfSense. "
                           f"Change the address type in the pfSense GUI.")
        ip, pfx = op["cidr"].split("/")
        it["ipaddr"], it["subnet"] = ip, int(pfx)
    elif k == "if_link":
        m["interfaces"][op["iface"]]["enable"] = op["state"] != "down"
    elif k == "svc_set":
        if op["name"] in BUILTIN_SERVICES:
            raise CliError(f"{op['name']} is a predefined service.")
        if op["name"] in m["aliases"] and op["name"] not in m["services"]:
            raise CliError(f"{op['name']} is already a pfSense alias that is not a service.")
        m["services"][op["name"]] = {"protocol": op["protocol"], "port": op["port"]}
    elif k == "svc_del":
        if op["name"] not in m["services"]:
            raise CliError(f"No service named {op['name']}.")
        used = [r["name"] for r in m["rules"] if op["name"] in r["service"]]
        if used:
            raise CliError(f"Service {op['name']} is used by rule {', '.join(used)}.")
        del m["services"][op["name"]]
    else:
        raise CliError(f"internal error: unknown op {k}")


def replay(base, ops):
    m = copy.deepcopy(base)
    for op in ops:
        apply_op(m, op)
    return m


def validate(m):
    errs = []
    for r in m["rules"]:
        if not r["from"]:
            errs.append(f"rulebase security rules {r['name']}: 'from' is not set")
        if not r["to"]:
            errs.append(f"rulebase security rules {r['name']}: 'to' is not set")
        for z in r["from"]:
            if z in [it["name"] for i, it in m["interfaces"].items() if i in m["foreign"]]:
                errs.append(f"rule {r['name']}: rules on {z} are managed by ios_pfsense")
    for rt in m["routes"]:
        if not rt["network"] or not rt["gateway"]:
            errs.append(f"static-route {rt['name']}: needs both destination and nexthop")
    return errs


def expand(m):
    """Security rules -> {iface_id: [(tag, pf_rule), ...]} in rule order."""
    managed = {iid: [] for iid in m["interfaces"]}
    for rule in m["rules"]:
        k = 0
        for fz in rule["from"]:
            fiid = zone_of(m, fz)
            targets = []
            for tz in rule["to"]:
                tiid = zone_of(m, tz) if tz != "any" else None
                targets.append((tz, zone_net(m, tiid) if tiid else None))
            for src in rule["source"]:
                for dst in rule["destination"]:
                    tlist = targets if dst == "any" else targets[:1]
                    for tz, tnet in tlist:
                        for svc in rule["service"]:
                            if svc in BUILTIN_SERVICES:
                                proto, port = BUILTIN_SERVICES[svc]
                            elif svc in m["services"]:
                                proto, port = m["services"][svc]["protocol"], svc
                            else:
                                p_, _, port = svc.partition("/")
                                proto = None if p_ == "any" else p_
                                port = None if port in ("", "any") else port
                            k += 1
                            tag = f"[pan {rule['name']} {k}]"
                            managed[fiid].append((tag, {
                                "type": ACTIONS[rule["action"]], "protocol": proto,
                                "source": src, "source_port": None,
                                "destination": (tnet or "any") if dst == "any" else dst,
                                "destination_port": port, "log": rule["log_end"],
                                "disabled": rule["disabled"],
                                "descr": f"{tag} to:{tz} {rule['description']}".strip()}))
    for iid, lst in managed.items():
        if lst:
            lst.append((DEFAULT_TAG, {"type": "block", "protocol": None, "source": "any",
                                      "source_port": None, "destination": "any",
                                      "destination_port": None, "log": False, "disabled": False,
                                      "descr": f"{DEFAULT_TAG} interzone-default deny"}))
    return managed


def plan_candidate(m):
    return {"interfaces": m["interfaces"], "gateways": m["gateways"],
            "routes": [{"network": r["network"], "gateway": r["gateway"], "descr": r["descr"]}
                       for r in m["routes"]],
            "managed": expand(m),
            "aliases": {n: {"address": [s["port"].replace("-", ":")],
                            "descr": f"{SVC_PREFIX}{s['protocol']}] service {n}"}
                        for n, s in m["services"].items()},
            "alias_prefix": SVC_PREFIX}


# --------------------------------------------------------------------------
# Config tree (for show / set-format output)
# --------------------------------------------------------------------------

def config_tree(m):
    eth = {}
    for iid, it in m["interfaces"].items():
        node = {}
        if it["typev4"] == "static" and it["ipaddr"]:
            node["layer3"] = {"ip": [f"{it['ipaddr']}/{it['subnet']}"]}
        elif it["typev4"] == "dhcp":
            node["layer3"] = {"dhcp-client": {}}
        if not it["enable"]:
            node["link-state"] = "down"
        node["comment"] = f'"pfSense {iid} on {it["hwif"]}"'
        eth[it["name"]] = node
    routes = {}
    for r in m["routes"]:
        node = {}
        if r["network"]:
            node["destination"] = r["network"]
        if r["nexthop"]:
            key = "ip-address" if parse_ip(r["nexthop"]) else "pfsense-gateway"
            node["nexthop"] = {key: r["nexthop"]}
        routes[r["name"]] = node
    zones = {it["name"]: {"network": {"layer3": [it["name"]]}} for it in m["interfaces"].values()}
    addresses = {}
    for n, a in m["aliases"].items():
        if a.get("type") in ("host", "network"):
            addresses[n] = {"ip-netmask": list(a.get("address") or [])}
    services = {n: {"protocol": {s["protocol"]: {"port": s["port"]}}}
                for n, s in m["services"].items()}
    rules = {}
    for r in m["rules"]:
        node = {"from": r["from"], "to": r["to"], "source": r["source"],
                "destination": r["destination"], "service": r["service"],
                "application": r["application"], "action": r["action"],
                "log-end": "yes" if r["log_end"] else "no"}
        if r["description"]:
            node["description"] = f'"{r["description"]}"'
        if r["disabled"]:
            node["disabled"] = "yes"
        rules[r["name"]] = node
    return {
        "network": {"interface": {"ethernet": eth},
                    "virtual-router": {"default": {"routing-table": {"ip": {"static-route": routes}}}}},
        "zone": zones,
        "address": addresses,
        "service": services,
        "rulebase": {"security": {"rules": rules}},
    }


def _member(v):
    if isinstance(v, list):
        return v[0] if len(v) == 1 else "[ " + " ".join(v) + " ]"
    return str(v)


def render_brace(node, indent=0):
    out = []
    pad = "  " * indent
    for k, v in node.items():
        if isinstance(v, dict):
            if v:
                out.append(f"{pad}{k} {{")
                out.extend(render_brace(v, indent + 1))
                out.append(f"{pad}}}")
            else:
                out.append(f"{pad}{k};")
        else:
            out.append(f"{pad}{k} {_member(v)};")
    return out


def render_set(node, path):
    out = []
    for k, v in node.items():
        if isinstance(v, dict):
            if v:
                out.extend(render_set(v, path + [k]))
            else:
                out.append("set " + " ".join(path + [k]))
        else:
            out.append("set " + " ".join(path + [k, _member(v)]))
    return out


def tree_get(tree, path):
    node = tree
    for p in path:
        if not isinstance(node, dict):
            return None
        hit = next((k for k in node if k.lower() == p.lower()), None)
        if hit is None:
            return None
        node = node[hit]
    return node


# --------------------------------------------------------------------------
# Custom argument parsers
# --------------------------------------------------------------------------

class RuleAttrs:
    """Pairs after 'set rulebase security rules NAME': from X to Y ..."""
    ATTRS = [("action", "Action setting"), ("application", "Application (only 'any' on pfSense)"),
             ("description", "Description"), ("destination", "Destination address"),
             ("disabled", "Disable the rule"), ("from", "Source zone (pfSense interface)"),
             ("log-end", "Log at session end"), ("log-start", "Log at session start"),
             ("service", "Service"), ("source", "Source address"),
             ("to", "Destination zone (pfSense interface)")]

    def __init__(self, shell):
        self.shell = shell

    def values(self, attr):
        m = self.shell.cand
        if attr in ("from", "to"):
            z = [(it["name"], f"zone (pfSense {iid})") for iid, it in m["interfaces"].items()]
            return ([("any", "any zone")] if attr == "to" else []) + z
        if attr in ("source", "destination"):
            return [("any", "any"), ("A.B.C.D/N", "IP address or network")] + \
                   [(n, "address object (pfSense alias)") for n, a in m["aliases"].items()
                    if a.get("type") in ("host", "network")]
        if attr == "service":
            return [(n, "predefined") for n in BUILTIN_SERVICES] + \
                   [(n, "service object") for n in m["services"]]
        if attr == "application":
            return [("any", "any application")]
        if attr == "action":
            return [(a, "") for a in ACTIONS]
        if attr in ("log-end", "log-start", "disabled"):
            return [("yes", ""), ("no", "")]
        if attr == "description":
            return [("VALUE", "text (use quotes for spaces)")]
        return []

    def _walk(self, toks):
        """Return (pairs, expected_options)."""
        toks = tokenize(" ".join(toks))
        pairs, i = [], 0
        attrs = [a for a, _ in self.ATTRS]
        while i < len(toks):
            try:
                a = core.match_keyword(toks[i], attrs)
            except CliError:
                raise CliError("ambiguous", i)
            if a is None:
                raise CliError("invalid", i)
            i += 1
            if i >= len(toks):
                opts = self.values(a)
                if a in LIST_ATTRS:
                    opts = opts + [("[", "start a list")]
                return pairs, opts, True
            tok = toks[i]
            if tok == "[" and a in LIST_ATTRS:
                vals = []
                i += 1
                while i < len(toks) and toks[i] != "]":
                    vals.append(toks[i])
                    i += 1
                if i >= len(toks):
                    return pairs, self.values(a) + [("]", "end the list")], True
                i += 1
                pairs.append((a, vals, i - 1))
                continue
            if a == "description":
                pairs.append((a, tok.strip('"'), i))
            elif a in ("action", "log-end", "log-start", "disabled"):
                choices = [w for w, _ in self.values(a)]
                try:
                    w = core.match_keyword(tok, choices)
                except CliError:
                    raise CliError("ambiguous", i)
                if w is None:
                    raise CliError("invalid", i)
                pairs.append((a, w, i))
            else:
                pairs.append((a, tok, i))
            i += 1
        return pairs, self.ATTRS + [("<Enter>", "Finish input")], False

    def options(self, toks, partial):
        try:
            _, opts, _ = self._walk(toks)
        except CliError:
            return []
        if partial is None:
            return opts
        return [(w, h) for w, h in opts if w.lower().startswith(partial.lower())
                and w not in ("A.B.C.D/N", "VALUE", "<Enter>")]

    def parse(self, toks, base):
        try:
            pairs, _, open_ = self._walk(toks)
        except CliError as e:
            if e.pos is not None:
                e.pos += base
            raise
        if open_:
            raise CliError("incomplete")
        return pairs


class RouteAttrs:
    ATTRS = [("destination", "Destination IP address/prefix"), ("interface", "Interface (informational)"),
             ("metric", "Metric (ignored on pfSense)"), ("nexthop", "Next hop")]

    def _walk(self, toks):
        out, i = {}, 0
        while i < len(toks):
            try:
                a = core.match_keyword(toks[i], [x for x, _ in self.ATTRS])
            except CliError:
                raise CliError("ambiguous", i)
            if a is None:
                raise CliError("invalid", i)
            i += 1
            if a == "nexthop":
                if i >= len(toks):
                    return out, [("ip-address", "Next hop IP address"),
                                 ("pfsense-gateway", "A pfSense gateway by name")], True
                w = core.match_keyword(toks[i], ["ip-address", "pfsense-gateway"])
                if w is None:
                    raise CliError("invalid", i)
                i += 1
                if i >= len(toks):
                    return out, [("A.B.C.D" if w == "ip-address" else "NAME", "")], True
                if w == "ip-address" and not parse_ip(toks[i]):
                    raise CliError("invalid", i)
                out["nexthop"] = toks[i]
            else:
                if i >= len(toks):
                    hint = {"destination": "A.B.C.D/N", "interface": "NAME", "metric": "<1-65535>"}[a]
                    return out, [(hint, "")], True
                if a == "destination":
                    if not parse_cidr(toks[i]):
                        raise CliError("invalid", i)
                    out["destination"] = parse_cidr(toks[i])
            i += 1
        return out, self.ATTRS + [("<Enter>", "Finish input")], False

    def options(self, toks, partial):
        try:
            _, opts, _ = self._walk(toks)
        except CliError:
            return []
        if partial is None:
            return opts
        return [(w, h) for w, h in opts if w.startswith(partial.lower())]

    def parse(self, toks, base):
        try:
            out, _, open_ = self._walk(toks)
        except CliError as e:
            if e.pos is not None:
                e.pos += base
            raise
        if open_:
            raise CliError("incomplete")
        return out


EDIT_PATTERNS = [
    ["rulebase", "security", "rules", "<rule>"],
    ["network", "virtual-router", "default", "routing-table", "ip", "static-route", "<route>"],
    ["network", "interface", "ethernet", "<iface>"],
    ["service", "<service>"],
]


class EditPath:
    def __init__(self, shell):
        self.shell = shell

    def names(self, kind):
        m = self.shell.cand
        if kind == "<rule>":
            return [r["name"] for r in m["rules"]]
        if kind == "<route>":
            return [r["name"] for r in m["routes"]]
        if kind == "<iface>":
            return [it["name"] for it in m["interfaces"].values()]
        return list(m["services"])

    def _walk(self, toks):
        """Return (pattern view, values) for the full path (current level + toks)."""
        base = list(self.shell.path)
        full = base + list(toks)
        view, vals = [], []
        for i, tok in enumerate(full):
            rel = max(i - len(base), 0)
            cands = [p for p in EDIT_PATTERNS if len(p) > i and p[:i] == view]
            kws = sorted({p[i] for p in cands if not p[i].startswith("<")})
            ph = [p[i] for p in cands if p[i].startswith("<")]
            try:
                w = core.match_keyword(tok, kws) if kws else None
            except CliError:
                raise CliError("ambiguous", rel)
            if w is not None:
                view.append(w)
                vals.append(w)
            elif ph:
                view.append(ph[0])
                vals.append(tok)
            else:
                raise CliError("invalid", rel)
        return view, vals

    def options(self, toks, partial):
        try:
            view, _ = self._walk(toks)
        except CliError:
            return []
        i = len(view)
        opts = []
        for w in sorted({p[i] for p in EDIT_PATTERNS if len(p) > i and p[:i] == view}):
            if w.startswith("<"):
                opts.extend((n, w.strip("<>")) for n in self.names(w))
                opts.append(("NAME", f"new {w.strip('<>')}"))
            else:
                opts.append((w, ""))
        if view:
            opts.append(("<Enter>", "Finish input"))
        if partial is not None:
            opts = [(w, h) for w, h in opts if w.lower().startswith(partial.lower())
                    and w not in ("NAME", "<Enter>")]
        return opts

    def parse(self, toks, base):
        try:
            _, vals = self._walk(toks)
        except CliError as e:
            if e.pos is not None:
                e.pos += base
            raise
        return vals


class ShowPath:
    def __init__(self, shell):
        self.shell = shell

    def options(self, toks, partial):
        node = tree_get(config_tree(self.shell.cand), list(self.shell.path) + list(toks))
        if not isinstance(node, dict):
            return [("<Enter>", "Finish input")] if partial is None else []
        opts = [(k, "") for k in node] + ([("<Enter>", "Finish input")] if partial is None else [])
        if partial is not None:
            opts = [(w, h) for w, h in opts if w.lower().startswith(partial.lower())]
        return opts

    def parse(self, toks, base):
        return list(toks)


# --------------------------------------------------------------------------
# The shell
# --------------------------------------------------------------------------

class PanShell(core.ShellBase):
    tool = "panos-pfsense"
    ns_re = r"^\[(pan|pan-default) "

    def __init__(self, backend):
        super().__init__(backend)
        self.mode = "op"
        self.path = []
        self.output_format = "default"
        self.user = getpass.getuser()
        self.base = pan_model(self.live)
        self.cand = copy.deepcopy(self.base)
        self.op_root = self._op_tree()
        self.cfg_root = self._cfg_tree()

    @property
    def host(self):
        return self.live["hostname"]

    def prompt(self):
        return f"{self.user}@{self.host}" + ("#" if self.mode == "config" else ">") + " "

    def root(self):
        return self.cfg_root if self.mode == "config" else self.op_root

    def before_prompt(self):
        if self.mode == "config":
            print()
            print("[edit" + (" " + " ".join(self.path) if self.path else "") + "]")

    def preprocess(self, line):
        if self.mode == "config":
            mt = re.match(r"^\s*run(\s+|$)", line)
            if mt:
                return self.op_root, line[mt.end():]
            if self.path:
                mt = re.match(r"^\s*(set|delete)(\s+|$)", line)
                if mt:
                    return self.cfg_root, (f"{mt.group(1)} {' '.join(self.path)} "
                                           f"{line[mt.end():]}")
        return self.root(), line

    def help_lines(self, options, partial):
        if partial is not None:
            return ["  ".join(w for w, _ in options)] if options else []
        width = max((len(w) for w, _ in options), default=0)
        out = []
        for w, h in options:
            if w in ("<cr>", "<Enter>"):
                out.append(f"  {'<Enter>'.ljust(width)}  Finish input")
            else:
                out.append(f"> {w.ljust(width)}  {h}".rstrip())
        return out

    def error_lines(self, line, err, tokens):
        if err.msg == "ambiguous":
            return ["Ambiguous command"]
        if err.msg == "invalid":
            if err.pos == 0 and tokens:
                return [f"Unknown command: {tokens[0][0]}"]
            return ["Invalid syntax."]
        if err.msg == "incomplete":
            return ["Incomplete command."]
        return [err.msg]

    def on_ctrl_c(self):
        pass

    # -- staging ------------------------------------------------------------
    def stage(self, op, line):
        new = copy.deepcopy(self.cand)
        apply_op(new, op)
        self.cand = new
        self.ops.append(op)
        self.op_lines.append(line)

    # -- trees --------------------------------------------------------------
    def _op_tree(self):
        return core.Node("", "").add(
            kw("configure", "Manipulate software configuration information", self.configure),
            kw("show", "Show operational information", None,
               kw("interface", "Show interface information", None,
                  kw("all", "Show all interfaces", self.show_interface),
                  arg("word", "Interface name", self.show_interface, display="NAME")),
               kw("routing", "Show routing information", None,
                  kw("route", "Show routing table", self.show_route)),
               kw("running", "Show running operational parameters", None,
                  kw("security-policy", "Show running security policy", self.show_policy)),
               kw("system", "Show system information", None,
                  kw("info", "Show system information", self.show_sysinfo)),
               kw("config", "Show configuration", None,
                  kw("running", "Show the running (committed) configuration", self.show_config_running),
                  kw("candidate", "Show the candidate configuration", self.show_config_candidate),
                  kw("diff", "Show the uncommitted changes", self.show_diff)),
               kw("jobs", "Show job information", None,
                  kw("all", "Show all commit jobs", self.show_jobs)),
               kw("clock", "Show the system clock", self.show_clock)),
            kw("request", "Make system-level requests", None,
               kw("commit", "Commit requests", None,
                  kw("confirm", "Keep the last 'commit confirmed'", self.req_confirm),
                  kw("rollback", "Undo the last commit on this firewall", self.req_rollback))),
            kw("set", "Set operational parameters", None,
               kw("cli", "Set CLI parameters", None,
                  kw("config-output-format", "Set the output format of 'show' in configure",
                     None, kw("default", "Hierarchical format", self.set_format),
                     kw("set", "Set-command format", self.set_format)))),
            kw("exit", "Exit this session", self.quit),
            kw("quit", "Exit this session", self.quit),
        )

    def _cfg_tree(self):
        rule = arg("word", "Rule name", None, display="NAME")
        rule.add(custom("attrs", "", RuleAttrs(self), self.set_rule))
        rule.func = self.set_rule_empty
        route = arg("word", "Static route name", None, display="NAME")
        route.add(custom("attrs", "", RouteAttrs(), self.set_route))
        iface = arg("word", "Interface (pfSense name)", None, display="NAME")
        iface.add(kw("layer3", "Layer3 settings", None,
                     kw("ip", "Interface IP address", None,
                        arg("cidr", "IP address/prefix", self.set_if_ip))),
                  kw("link-state", "Link state", None,
                     kw("auto", "Up", self.set_if_link), kw("up", "Up", self.set_if_link),
                     kw("down", "Administratively down", self.set_if_link)))
        svc = arg("word", "Service name", None, display="NAME")
        svc.add(kw("protocol", "Protocol", None,
                   *[kw(p, p.upper(), None,
                        kw("port", "Destination port or range (8080 or 1000-2000)", None,
                           arg("word", "Port", self.set_service, display="PORT")))
                     for p in ("tcp", "udp")]))

        def vr(leaf):
            return kw("network", "Network configuration", None,
                      kw("virtual-router", "Virtual router", None,
                         kw("default", "The only virtual router on pfSense", None,
                            kw("routing-table", "Routing table", None,
                               kw("ip", "IPv4 routing table", None,
                                  kw("static-route", "Static routes", None, leaf))))))

        set_net = vr(route)
        set_net.add(kw("interface", "Network interfaces", None,
                       kw("ethernet", "Ethernet interfaces (pfSense interfaces)", None, iface)))
        set_ = kw("set", "Set a parameter", None,
                  kw("rulebase", "Rulebase", None,
                     kw("security", "Security policy", None,
                        kw("rules", "Security rules", None, rule))),
                  set_net,
                  kw("service", "Service objects (kept as pfSense port aliases)", None, svc))
        del_ = kw("delete", "Delete a parameter", None,
                  kw("rulebase", "Rulebase", None,
                     kw("security", "Security policy", None,
                        kw("rules", "Security rules", None,
                           arg("word", "Rule name", self.del_rule, display="NAME")))),
                  vr(arg("word", "Static route name", self.del_route, display="NAME")),
                  kw("service", "Service objects", None,
                     arg("word", "Service name", self.del_service, display="NAME")))
        ref = arg("word", "Rule name", self.move_rule, display="NAME")
        move = kw("move", "Move a rule", None,
                  kw("rulebase", "Rulebase", None,
                     kw("security", "Security policy", None,
                        kw("rules", "Security rules", None,
                           arg("word", "Rule name", None,
                               kw("top", "Move to the top", self.move_rule),
                               kw("bottom", "Move to the bottom", self.move_rule),
                               kw("before", "Move before a rule", None, ref),
                               kw("after", "Move after a rule", None, ref),
                               display="NAME")))))
        rename = kw("rename", "Rename a rule", None,
                    kw("rulebase", "Rulebase", None,
                       kw("security", "Security policy", None,
                          kw("rules", "Security rules", None,
                             arg("word", "Rule name", None,
                                 kw("to", "New name", None,
                                    arg("word", "New rule name", self.rename_rule, display="NAME")),
                                 display="NAME")))))
        return core.Node("", "").add(
            set_, del_, move, rename,
            kw("edit", "Edit a configuration level", None,
               custom("path", "", EditPath(self), self.edit)),
            kw("up", "Go up one level", self.up),
            kw("top", "Go to the top level", self.top),
            kw("show", "Show the candidate configuration", self.show_cfg,
               custom("path", "", ShowPath(self), self.show_cfg)),
            kw("commit", "Commit the candidate configuration", self.commit_cmd,
               kw("description", "Commit description", None,
                  arg("line", "Description", self.commit_cmd)),
               kw("confirmed", "Roll back automatically unless confirmed", None,
                  arg("num:1-60", "Minutes to wait for 'request commit confirm'", self.commit_cmd))),
            kw("revert", "Revert the candidate configuration", None,
               kw("config", "Discard all uncommitted changes", self.revert)),
            kw("run", "Run an operational-mode command", None, arg("line", "Command")),
            kw("exit", "Exit from configuration mode", self.exit_cfg),
            kw("quit", "Exit from configuration mode", self.exit_cfg),
        )

    # -- op commands --------------------------------------------------------
    def configure(self, v, k):
        print("Entering configuration mode")
        self.mode, self.path = "config", []

    def quit(self, v, k):
        self.running = False

    def set_format(self, v, k):
        self.output_format = k[-1]

    def show_clock(self, v, k):
        self.p(dt.datetime.now().astimezone().strftime("%a %b %d %H:%M:%S %Z %Y"))

    def show_sysinfo(self, v, k):
        self.refresh()
        self.p(f"hostname: {self.host}")
        self.p(f"sw-version: pfSense {self.live['version']}")
        self.p(f"model: pfSense (managed by panos-pfsense {VERSION})")
        self.p(f"management: {self.backend.label} (pfSense REST API)")
        self.p(f"interfaces: {len(self.live['interfaces'])}")

    def show_interface(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        ids = list(m["interfaces"])
        if v:
            iid = zone_of(m, v[0])
            if iid is None:
                raise CliError(f"Interface {v[0]} does not exist.")
            ids = [iid]
        self.p(f"total configured interfaces: {len(m['interfaces'])}")
        self.p("")
        self.p(f"{'name':<14}{'id':<7}{'port':<15}{'state':<9}{'zone':<12}address")
        self.p("-" * 78)
        for iid in ids:
            it = m["interfaces"][iid]
            state = "down" if not it["enable"] else ("up" if it["status"] == "up" else "down")
            if it["typev4"] == "static" and it["ipaddr"]:
                addr = f"{it['ipaddr']}/{it['subnet']}"
            elif it.get("live_ip"):
                addr = f"{it['live_ip']}/{it['live_subnet']} (dhcp)"
            else:
                addr = "N/A"
            self.p(f"{it['name'][:13]:<14}{iid:<7}{it['hwif'][:14]:<15}{state:<9}"
                   f"{it['name'][:11]:<12}{addr}")

    def show_route(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        self.p("flags: A:active, C:connect, S:static")
        self.p("")
        self.p("VIRTUAL ROUTER: default (pfSense)")
        self.p("  ==========")
        self.p(f"{'destination':<20}{'nexthop':<18}{'metric':<8}{'flags':<7}interface")
        rows = []
        for it in m["interfaces"].values():
            ip = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
            pfx = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
            if ip and pfx and it["enable"]:
                net = ipaddress.IPv4Network(f"{ip}/{pfx}", strict=False)
                rows.append((net, f"{str(net):<20}{'0.0.0.0':<18}{'0':<8}{'A C':<7}{it['name']}"))
        for r in m["routes"]:
            g = m["gateways"].get(r["gateway"], {})
            ifn = m["interfaces"].get(g.get("interface"), {}).get("name", "?")
            rows.append((ipaddress.IPv4Network(r["network"]),
                         f"{r['network']:<20}{str(r['nexthop'])[:17]:<18}{'10':<8}{'A S':<7}{ifn}"))
        for _, line in sorted(rows, key=lambda x: (int(x[0].network_address), x[0].prefixlen)):
            self.p(line)
        self.p("")
        self.p(f"total routes shown: {len(rows)}")

    def show_policy(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        if not m["rules"]:
            self.p("No security rules are managed by panos-pfsense on this firewall.")
        for i, r in enumerate(m["rules"], 1):
            self.p(f'"{r["name"]}; index: {i}" {{')
            for key in ("from", "to", "source", "destination", "service", "application"):
                self.p(f"        {key} {_member(r[key])};")
            self.p(f"        action {r['action']};")
            if r["disabled"]:
                self.p("        disabled yes;")
            self.p("}")
            self.p("")
        self.p('"interzone-default" { action deny; }   (added on every zone that has rules)')
        names = {iid: it["name"] for iid, it in self.live["interfaces"].items()}
        for iid, it in self.live["interfaces"].items():
            gui = [r for r in self.live["rules"] if iid in r["interface"] and not tag_of(r)
                   and not r.get("floating")]
            if gui:
                self.p(f"# {len(gui)} pfSense GUI rule(s) on {it['name']} are not managed here.")

    def _show_tree(self, tree, path):
        node = tree_get(tree, path)
        if node is None:
            raise CliError("Invalid syntax.")
        if not isinstance(node, dict):
            self.p(f"{path[-1]} {_member(node)};")
            return
        if self.output_format == "set":
            for l in render_set(node, list(path)):
                self.p(l)
        else:
            for l in render_brace(node, 0):
                self.p(l)

    def show_config_running(self, v, k):
        self.refresh()
        self._show_tree(config_tree(pan_model(self.live)), [])

    def show_config_candidate(self, v, k):
        self._show_tree(config_tree(self.cand), [])

    def show_diff(self, v, k):
        if not self.ops:
            self.p("No uncommitted changes.")
            return
        for l in self.op_lines:
            self.p("  " + l)
        self.refresh()
        try:
            cand = replay(pan_model(self.live), self.ops)
        except CliError as e:
            self.p(f"These no longer apply to the firewall as it is now: {e.msg}")
            return
        self.p("")
        self.p("pfSense changes on commit:")
        acts = core.plan(self.live, plan_candidate(cand), self.ns_re)
        for a in acts:
            d = core.describe_action(a, self.live)
            if d:
                self.p("  " + d)
        for e in validate(cand):
            self.p("  ! " + e)

    def show_jobs(self, v, k):
        entries = self.committer.journal()
        self.p(f"{'Enqueued':<27}{'ID':<10}{'Type':<8}{'Status':<16}{'User':<12}Description")
        self.p("-" * 90)
        for e in entries[-20:]:
            self.p(f"{e['time']:<27}{e['id']:<10}{'Commit':<8}{e['state']:<16}{e['user'][:11]:<12}"
                   f"{e.get('comment') or '; '.join(e['commands'])[:40]}")

    def req_confirm(self, v, k):
        if self.committer.confirm():
            self.p("Commit confirmed.")
        else:
            self.p("No commit is waiting for confirmation.")

    def req_rollback(self, v, k):
        e = self.committer.last_entry()
        if not e:
            self.p("Nothing to roll back.")
            return
        self.p(f"Last commit {e['id']} by {e['user']} at {e['time']}:")
        for c in e["commands"]:
            self.p("  " + c)
        if not self.ask("Undo it? (y or n) ", default="n"):
            return
        self.committer.rollback(e["id"])
        self.refresh()
        self.base = pan_model(self.live)
        self.cand = replay(self.base, self.ops) if self.ops else copy.deepcopy(self.base)

    # -- config commands ----------------------------------------------------
    def exit_cfg(self, v, k):
        if self.path:
            self.path = []
            return
        if self.ops:
            if not self.ask("There are uncommitted changes. Exit with uncommitted changes? (y or n) ",
                       default="n"):
                return
        self.mode = "op"

    def revert(self, v, k):
        n = len(self.ops)
        self.ops, self.op_lines = [], []
        self.cand = copy.deepcopy(self.base)
        self.p(f"Discarded {n} uncommitted change(s).")

    def edit(self, v, k):
        self.path = v[-1]

    def up(self, v, k):
        if self.path:
            self.path = self.path[:-1]

    def top(self, v, k):
        self.path = []

    def show_cfg(self, v, k):
        path = list(self.path) + (v[-1] if v else [])
        self._show_tree(config_tree(self.cand), path)

    def set_rule_empty(self, v, k):
        self.stage({"kind": "rule_set", "name": v[0], "attrs": []},
                   f"set rulebase security rules {v[0]}")

    def set_rule(self, v, k):
        name, pairs = v[0], v[-1]
        attrs = [(a, val) for a, val, _ in pairs]
        for a, val in attrs:
            if a == "service" and "application-default" in (val if isinstance(val, list) else [val]):
                self.p("Note: pfSense has no App-ID, so application-default matches any port.")
        text = " ".join(f"{a} {'[ ' + ' '.join(x) + ' ]' if isinstance(x, list) else x}"
                        for a, x in attrs)
        self.stage({"kind": "rule_set", "name": name, "attrs": attrs},
                   f"set rulebase security rules {name} {text}".rstrip())

    def del_rule(self, v, k):
        self.stage({"kind": "rule_del", "name": v[0]}, f"delete rulebase security rules {v[0]}")

    def move_rule(self, v, k):
        where = next(w for w in ("top", "bottom", "before", "after") if w in k)
        ref = v[1] if len(v) > 1 else None
        self.stage({"kind": "rule_move", "name": v[0], "where": where, "ref": ref},
                   f"move rulebase security rules {v[0]} {where}" + (f" {ref}" if ref else ""))

    def rename_rule(self, v, k):
        self.stage({"kind": "rule_rename", "name": v[0], "new": v[1]},
                   f"rename rulebase security rules {v[0]} to {v[1]}")

    def set_route(self, v, k):
        name, attrs = v[0], v[-1]
        self.stage({"kind": "route_set", "name": name, **attrs},
                   f"set network virtual-router default routing-table ip static-route {name} "
                   + " ".join(f"{a} {x}" for a, x in attrs.items()))

    def del_route(self, v, k):
        self.stage({"kind": "route_del", "name": v[0]},
                   f"delete network virtual-router default routing-table ip static-route {v[0]}")

    def _iface(self, name):
        iid = zone_of(self.cand, name)
        if iid is None:
            raise CliError(f"{name} is not a pfSense interface. Use 'run show interface all'.")
        return iid

    def set_if_ip(self, v, k):
        iid = self._iface(v[0])
        cidr = v[1]
        self.stage({"kind": "if_ip", "iface": iid, "cidr": cidr},
                   f"set network interface ethernet {v[0]} layer3 ip {cidr}")

    def set_if_link(self, v, k):
        iid = self._iface(v[0])
        self.stage({"kind": "if_link", "iface": iid, "state": k[-1]},
                   f"set network interface ethernet {v[0]} link-state {k[-1]}")

    def set_service(self, v, k):
        name, port = v[0], v[1]
        if not re.fullmatch(r"[A-Za-z0-9_]{1,31}", name):
            raise CliError(f"{name}: pfSense stores services as aliases, whose names allow only "
                           f"letters, digits and _ (up to 31). Try {re.sub(r'[^A-Za-z0-9_]', '_', name)[:31]}.")
        proto = "tcp" if "tcp" in k else "udp"
        mt = re.fullmatch(r"(\d+)(?:-(\d+))?", port)
        if not mt or not 0 < int(mt.group(1)) <= 65535 or (
                mt.group(2) and not int(mt.group(1)) <= int(mt.group(2)) <= 65535):
            raise CliError("Port must be a number or a range like 1000-2000.")
        self.stage({"kind": "svc_set", "name": name, "protocol": proto, "port": port},
                   f"set service {name} protocol {proto} port {port}")

    def del_service(self, v, k):
        self.stage({"kind": "svc_del", "name": v[0]}, f"delete service {v[0]}")

    # -- commit -------------------------------------------------------------
    def commit_cmd(self, v, k):
        minutes = int(v[0]) if "confirmed" in k else None
        comment = v[0] if "description" in k else ""
        if not self.ops:
            self.p("There are no changes to commit.")
            return
        if self.committer.pending_id:
            self.p("A commit is waiting for confirmation. Use 'run request commit confirm' "
                   "or 'run request commit rollback' first.")
            return
        self.refresh()
        try:
            cand = replay(pan_model(self.live), self.ops)
        except CliError as e:
            self.p(f"The firewall changed since these were staged: {e.msg}")
            self.p("Use 'run show config diff' and 'revert config', then make them again.")
            return
        errs = validate(cand)
        if errs:
            self.p("Validation Error:")
            for e in errs:
                self.p(f" {e}")
            self.p("Commit failed")
            return
        actions = core.plan(self.live, plan_candidate(cand), self.ns_re)
        if not actions:
            self.p("Configuration is already in place on the firewall; nothing to commit.")
            self.ops, self.op_lines = [], []
            self.base = pan_model(self.live)
            self.cand = copy.deepcopy(self.base)
            return
        if core.is_risky(actions) and not minutes:
            self.p("These changes touch firewall rules or interfaces and could cut off access.")
            self.p("Use 'commit confirmed <minutes>', then 'run request commit confirm' to keep them.")
            return
        self.p(f"Changes to apply on {self.host}:")
        for a in actions:
            d = core.describe_action(a, self.live)
            if d:
                self.p("  " + d)
        old_zones = {i for i, lst in expand(pan_model(self.live)).items() if lst}
        for iid, lst in expand(cand).items():
            if lst and iid not in old_zones:
                gui = [r for r in self.live["rules"] if iid in r["interface"] and not tag_of(r)
                       and not r.get("floating")]
                if gui:
                    self.p(f"  ! {len(gui)} pfSense GUI rule(s) on {cand['interfaces'][iid]['name']} "
                           f"will sit below interzone-default deny and stop matching.")
        if not self.ask("Commit? (y or n) ", default="n"):
            self.p("Commit cancelled. Changes are still in the candidate configuration.")
            return
        jobs = len(self.committer.journal()) + 1
        self.p(f"Commit job {jobs} is in progress.")
        if self.committer.commit(actions, self.op_lines, comment=comment, confirm_minutes=minutes):
            self.ops, self.op_lines = [], []
            self.refresh()
            self.base = pan_model(self.live)
            self.cand = copy.deepcopy(self.base)
            self.p("Configuration committed successfully")
            if minutes:
                self.p(f"Type 'run request commit confirm' within {minutes} minute(s) to keep it, "
                       f"or it will be rolled back.")
        else:
            self.p("Commit failed")


def main(argv=None):
    p = argparse.ArgumentParser(description="Palo Alto PAN-OS-style command line for pfSense.")
    core.add_common_args(p)
    args = p.parse_args(argv)
    backend = core.connect(args, "panos-pfsense")
    try:
        shell = PanShell(backend)
    except core.ApiError as e:
        raise SystemExit(f"Could not read the firewall: {e}")
    core.audit(shell.tool, backend.label, "login")
    print(f"panos-pfsense {VERSION}: PAN-OS-style CLI for pfSense "
          f"({shell.host}, pfSense {shell.live['version']}, {backend.label})")
    print("Zones are pfSense interfaces. Rule and interface changes need "
          "'commit confirmed <minutes>' then 'run request commit confirm'.")
    print()
    shell.loop()


if __name__ == "__main__":
    main()
