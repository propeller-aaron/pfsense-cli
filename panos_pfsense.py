#!/usr/bin/env python3
"""
panos_pfsense.py - a Palo Alto PAN-OS-style command line for pfSense.

    python panos_pfsense.py --host 192.168.1.1 --insecure
    python panos_pfsense.py --mock            (built-in lab firewall, no network)

Zones are pfSense interfaces (LAN, WAN, ...). Address objects are pfSense
aliases. Service objects are kept as pfSense port aliases. Security rules become
pfSense rules on the 'from' interface, above the GUI rules, followed by an
interzone-default deny. As on PAN-OS, configure-mode changes go into a candidate
configuration that `commit` applies; `load config version <job>` followed by
`commit` returns to an earlier committed version. See README.md.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import getpass
import ipaddress
import os
import re
import sys

import pfsense_core as core
from pfsense_core import CliError, arg, ask, custom, kw, parse_cidr, parse_ip, tag_of

VERSION = "0.1.0"
TAG_RE = re.compile(r"^\[pan (\S+) (\d+)\]\s?(?:to:(\S+))?\s?(?:sg:(\S+))?\s?(.*)$")
NAT_TAG_RE = re.compile(r"^\[pan-nat (\S+) (\d+)\] from:(\S+) to:(\S+) svc:(\S+)\s?(.*)$")
HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,252})")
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
        name, _, to, sg, desc = mt.groups()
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
        _add(rule["service"], sg or svc)
        rule["action"] = {"pass": "allow", "block": "deny", "reject": "reset-both"}.get(r.get("type"), "deny")
        rule["log_end"] = bool(r.get("log"))
        rule["disabled"] = bool(r.get("disabled"))
    load_extras(m, live)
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
        for n in address_names(m):
            if n.lower() == v.lower():
                return n
        raise CliError(f"{v} is not an address or an address object (pfSense alias).")
    if attr == "service":
        if v in BUILTIN_SERVICES or v in m["services"] or v in m.get("svc_groups", {}):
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
    if apply_extra(m, op):
        return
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
        if (op["name"] in m["aliases"] or op["name"] in m["addresses"] or op["name"] in
                m["addr_groups"] or op["name"] in m["svc_groups"]) and op["name"] not in m["services"]:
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
    for r in m["nat"]:
        if not r["from"] or not r["to"]:
            errs.append(f"rulebase nat rules {r['name']}: 'from' and 'to' must be set")
        if not r["src_xlate"] and not r["dst_xlate"]:
            errs.append(f"rulebase nat rules {r['name']}: no source-translation or "
                        f"destination-translation")
        if r["dst_xlate"] and (r["service"] in ("any", "application-default")) and \
                r["dst_xlate"].get("port"):
            errs.append(f"rulebase nat rules {r['name']}: translated-port needs a service with a port")
    for n, a in m["addresses"].items():
        if not a["type"]:
            errs.append(f"address {n}: needs ip-netmask, ip-range or fqdn")
    return errs


def _rule_services(m, rule):
    """(service name as written, protocol, port alias or number) for each pf rule."""
    out = []
    for svc in rule["service"]:
        if svc in m.get("svc_groups", {}):
            for x in m["svc_groups"][svc]["members"]:
                if x in m["services"]:
                    out.append((svc, m["services"][x]["protocol"], x))
                else:
                    pr, po = BUILTIN_SERVICES[x]
                    out.append((svc, pr, po))
        elif svc in BUILTIN_SERVICES:
            out.append((svc,) + BUILTIN_SERVICES[svc])
        elif svc in m["services"]:
            out.append((svc, m["services"][svc]["protocol"], svc))
        else:
            p_, _, port = svc.partition("/")
            out.append((svc, None if p_ == "any" else p_, None if port in ("", "any") else port))
    return out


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
                        for svc, proto, port in _rule_services(m, rule):
                            k += 1
                            tag = f"[pan {rule['name']} {k}]"
                            managed[fiid].append((tag, {
                                "type": ACTIONS[rule["action"]], "protocol": proto,
                                "source": src, "source_port": None,
                                "destination": (tnet or "any") if dst == "any" else dst,
                                "destination_port": port, "log": rule["log_end"],
                                "disabled": rule["disabled"],
                                "descr": (f"{tag} to:{tz} "
                                          + (f"sg:{svc} " if svc in m["svc_groups"] else "")
                                          + rule["description"]).strip()}))
    for iid, lst in managed.items():
        if lst:
            lst.append((DEFAULT_TAG, {"type": "block", "protocol": None, "source": "any",
                                      "source_port": None, "destination": "any",
                                      "destination_port": None, "log": False, "disabled": False,
                                      "descr": f"{DEFAULT_TAG} interzone-default deny"}))
    return managed


def plan_candidate(m):
    objs, settings = extra_objects(m, None)
    return {"interfaces": m["interfaces"], "gateways": m["gateways"],
            "routes": [{"network": r["network"], "gateway": r["gateway"], "descr": r["descr"]}
                       for r in m["routes"]],
            "managed": expand(m),
            "objects": objs, "settings": settings}


# --------------------------------------------------------------------------
# Objects, NAT, DHCP, DNS proxy and device settings
# --------------------------------------------------------------------------

def _tagged(live, kind, prefix):
    for x in (live.get("objects") or {}).get(kind) or []:
        if (x.get("descr") or "").startswith(prefix):
            yield x


def load_extras(m, live):
    """Fill the parts of the model that are not security rules or routes."""
    m["settings"] = copy.deepcopy(live.get("settings") or {})
    m["addresses"], m["addr_groups"], m["svc_groups"] = {}, {}, {}
    plain = {}
    for n, a in live["aliases"].items():
        d = a.get("descr") or ""
        mt = re.match(r"^\[pan-addr (\S+)\]\s?(.*)$", d)
        if mt:
            m["addresses"][n] = {"type": mt.group(1), "value": (a.get("address") or [""])[0],
                                 "description": mt.group(2)}
            continue
        mt = re.match(r"^\[pan-addrgrp\]\s?(.*)$", d)
        if mt:
            m["addr_groups"][n] = {"members": list(a.get("address") or []),
                                   "description": mt.group(1)}
            continue
        mt = re.match(r"^\[pan-svcgrp\] members: ([^|]*)\|?\s?(.*)$", d)
        if mt:
            m["svc_groups"][n] = {"members": mt.group(1).split(), "description": mt.group(2)}
            continue
        if d.startswith(SVC_PREFIX):
            continue
        plain[n] = a
    m["aliases"] = plain
    # NAT
    nat, by = [], {}
    for kind in ("port_forward", "outbound_nat"):
        for x in _tagged(live, kind, "[pan-nat "):
            mt = NAT_TAG_RE.match(x.get("descr") or "")
            if not mt:
                continue
            name, _, fz, tz, svc, desc = mt.groups()
            r = by.get(name)
            if r is None:
                r = {"name": name, "from": [], "to": tz, "source": [], "destination": [],
                     "service": svc, "src_xlate": None, "dst_xlate": None,
                     "description": desc, "disabled": bool(x.get("disabled"))}
                by[name] = r
                nat.append(r)
            _add(r["from"], fz)
            _add(r["source"], x.get("source") or "any")
            dst = x.get("destination") or "any"
            if kind == "port_forward":
                _add(r["destination"], dst)
                r["dst_xlate"] = {"address": x.get("target"),
                                  "port": x.get("local_port") if x.get("local_port") != x.get(
                                      "destination_port") else None}
            else:
                _add(r["destination"], dst)
                t = x.get("target") or ""
                if t.endswith(":ip") or (t.endswith("ip") and zone_of(m, t[:-2])):
                    iid = t[:-3] if t.endswith(":ip") else t[:-2]
                    r["src_xlate"] = {"type": "dynamic-ip-and-port",
                                      "interface": m["interfaces"].get(iid, {}).get("name", iid)}
                else:
                    r["src_xlate"] = {"type": "static-ip" if x.get("static_nat_port")
                                      else "dynamic-ip-and-port", "address": t}
    m["nat"] = nat
    # DNS proxy static entries
    m["dns"] = {}
    for x in _tagged(live, "host_override", "[pan-dns "):
        mt = re.match(r"^\[pan-dns (\S+) (\S+)\]", x.get("descr") or "")
        if mt:
            m["dns"][(mt.group(1), mt.group(2))] = {
                "domain": f"{x.get('host')}.{x.get('domain')}", "address": list(x.get("ip") or [])}
    # DHCP
    m["dhcp"] = {}
    for x in (live.get("objects") or {}).get("dhcp_server") or []:
        m["dhcp"][x.get("id")] = {f: copy.deepcopy(x.get(f)) for f in core.OBJ_KINDS["dhcp_server"]["fields"]}
    m["dhcp_res"] = {}
    for x in _tagged(live, "dhcp_static", "[pan-dhcp]"):
        m["dhcp_res"][(x.get("mac") or "").lower()] = {"iface": x.get("parent_id"),
                                                      "ip": x.get("ipaddr")}


def syslog_hosts(m):
    lg = m["settings"].get("logs") or {}
    return [lg.get(x) for x in ("remoteserver", "remoteserver2", "remoteserver3") if lg.get(x)]


def address_names(m):
    return list(m["aliases"]) + list(m["addresses"]) + list(m["addr_groups"])


def _need(m, key, what):
    st = m["settings"].get(key)
    if st is None:
        raise CliError(f"This firewall's REST API does not offer {what}.")
    return st


def apply_extra(m, op):
    """Ops for objects and settings. Returns False if op is not one of them."""
    k = op["kind"]
    if k == "sys_set":
        _need(m, op["key"], op["key"])[op["field"]] = op["value"]
    elif k in ("slot_set", "slot_del"):
        if op["key"] == "dns":
            st = _need(m, "dns", "DNS server settings")
            cur = list(st.get("dnsserver") or [])
        else:
            if m["settings"].get("ntp") is None:
                raise CliError("This firewall's REST API does not offer NTP settings.")
            cur = [t["timeserver"] for t in m["settings"]["ntp"]]
        i = op["idx"]
        if k == "slot_set":
            if op["key"] == "dns" and not parse_ip(op["value"]):
                raise CliError("A DNS server must be an IP address.")
            if op["value"] in cur and cur.index(op["value"]) != i:
                cur.remove(op["value"])
            if i < len(cur):
                cur[i] = op["value"]
            else:
                cur.append(op["value"])
        else:
            if i >= len(cur):
                raise CliError("That server is not set.")
            del cur[i]
        if op["key"] == "dns":
            st["dnsserver"] = cur
        else:
            old = {t["timeserver"]: t for t in m["settings"]["ntp"]}
            m["settings"]["ntp"] = [old.get(a) or {"timeserver": a,
                                                   "type": "pool" if "pool" in a else "server",
                                                   "prefer": False, "noselect": False}
                                    for a in cur]
    elif k in ("log_add", "log_del"):
        st = _need(m, "logs", "syslog settings")
        slots = ("remoteserver", "remoteserver2", "remoteserver3")
        hosts = [st.get(x) for x in slots if st.get(x)]
        if k == "log_add":
            if op["server"] not in hosts:
                if len(hosts) >= 3:
                    raise CliError("pfSense sends to at most 3 remote syslog servers.")
                hosts.append(op["server"])
        else:
            if op["server"] not in hosts:
                raise CliError(f"{op['server']} is not a syslog server here.")
            hosts.remove(op["server"])
        for i, x in enumerate(slots):
            st[x] = hosts[i] if i < len(hosts) else None
        st["enableremotelogging"] = bool(hosts)
        if hosts:
            st["logall"] = True
    elif k == "addr_set":
        n = op["name"]
        if n in m["aliases"] or n in m["addr_groups"] or n in m["services"] or n in m["svc_groups"]:
            raise CliError(f"{n} is already used by another object.")
        a = m["addresses"].setdefault(n, {"type": None, "value": None, "description": ""})
        if op.get("type"):
            a["type"], a["value"] = op["type"], op["value"]
        if op.get("description") is not None:
            a["description"] = op["description"]
    elif k == "addrgrp_set":
        n = op["name"]
        if n in m["aliases"] or n in m["addresses"] or n in m["services"] or n in m["svc_groups"]:
            raise CliError(f"{n} is already used by another object.")
        g = m["addr_groups"].setdefault(n, {"members": [], "description": ""})
        if op.get("members") is not None:
            for x in op["members"]:
                if x not in address_names(m) or x == n:
                    raise CliError(f"{x} is not an address or address group.")
            g["members"] = list(op["members"])
        if op.get("description") is not None:
            g["description"] = op["description"]
    elif k == "svcgrp_set":
        n = op["name"]
        if n in m["aliases"] or n in m["addresses"] or n in m["addr_groups"] or n in m["services"]:
            raise CliError(f"{n} is already used by another object.")
        for x in op["members"]:
            if x not in m["services"] and x not in BUILTIN_PORTS:
                raise CliError(f"{x} is not a service with a port (groups cannot hold any).")
        m["svc_groups"][n] = {"members": list(op["members"]), "description": ""}
    elif k in ("addr_del", "addrgrp_del", "svcgrp_del"):
        table = {"addr_del": "addresses", "addrgrp_del": "addr_groups",
                 "svcgrp_del": "svc_groups"}[k]
        n = op["name"]
        if n not in m[table]:
            raise CliError(f"No {table.replace('_', ' ')[:-1]} named {n} is managed here.")
        users = [r["name"] for r in m["rules"] for f in ("source", "destination", "service")
                 if n in r[f]]
        users += [g for g, x in m["addr_groups"].items() if n in x["members"]]
        users += [r["name"] for r in m["nat"] if n in r["source"] + r["destination"]]
        if users:
            raise CliError(f"{n} is used by {', '.join(sorted(set(users)))}.")
        del m[table][n]
    elif k == "nat_set":
        r = next((x for x in m["nat"] if x["name"] == op["name"]), None)
        if r is None:
            r = {"name": op["name"], "from": [], "to": None, "source": ["any"],
                 "destination": ["any"], "service": "any", "src_xlate": None,
                 "dst_xlate": None, "description": "", "disabled": False}
            m["nat"].append(r)
        for attr, val in op["attrs"]:
            if attr in ("from", "source", "destination"):
                vals = val if isinstance(val, list) else [val]
                vals = [check_value(m, "from" if attr == "from" else attr, v) for v in vals]
                if isinstance(val, list) or r[attr] in ([], ["any"]):
                    r[attr] = vals
                else:
                    for v in vals:
                        _add(r[attr], v)
            elif attr == "to":
                r["to"] = check_value(m, "to", val)
            elif attr == "service":
                v = check_value(m, "service", val)
                if v in m["svc_groups"]:
                    raise CliError("A NAT rule takes one service, not a group.")
                r["service"] = v
            elif attr == "description":
                r["description"] = val
            elif attr == "disabled":
                r["disabled"] = val == "yes"
            elif attr == "source-translation":
                if val is None:
                    r["src_xlate"] = None
                else:
                    if val.get("interface"):
                        val = dict(val, interface=m["interfaces"][zone_of(m, val["interface"])]["name"]
                                   if zone_of(m, val["interface"]) else None)
                        if not val["interface"]:
                            raise CliError("That interface is not a pfSense interface.")
                    r["src_xlate"] = val
            elif attr == "destination-translation":
                r["dst_xlate"] = val
    elif k == "nat_del":
        r = next((x for x in m["nat"] if x["name"] == op["name"]), None)
        if r is None:
            raise CliError(f"No NAT rule named {op['name']}.")
        m["nat"].remove(r)
    elif k == "nat_move":
        r = next((x for x in m["nat"] if x["name"] == op["name"]), None)
        if r is None:
            raise CliError(f"No NAT rule named {op['name']}.")
        m["nat"].remove(r)
        m["nat"].insert(0, r) if op["where"] == "top" else m["nat"].append(r)
    elif k == "dns_set":
        m["dns"][(op["proxy"], op["entry"])] = {"domain": op["domain"], "address": op["address"]}
    elif k == "dns_del":
        keys = [x for x in m["dns"] if x[0] == op["proxy"] and op.get("entry") in (None, x[1])]
        if not keys:
            raise CliError("No such DNS proxy entry.")
        for x in keys:
            del m["dns"][x]
    elif k == "dhcp_set":
        iid = op["iface"]
        if iid not in m["dhcp"]:
            raise CliError(f"pfSense has no DHCP server on {m['interfaces'][iid]['name']} "
                           f"(it needs a static address).")
        m["dhcp"][iid].update(op["fields"])
    elif k == "dhcp_res":
        if op.get("delete"):
            hit = [mac for mac, x in m["dhcp_res"].items() if x["ip"] == op["ip"]]
            if not hit:
                raise CliError(f"No reservation for {op['ip']}.")
            for mac in hit:
                del m["dhcp_res"][mac]
        else:
            if op["iface"] not in m["dhcp"]:
                raise CliError("That interface has no DHCP server in pfSense.")
            m["dhcp_res"][op["mac"].lower()] = {"iface": op["iface"], "ip": op["ip"]}
    else:
        return False
    return True


BUILTIN_PORTS = {"service-http": ("tcp", "80"), "service-https": ("tcp", "443")}


def svc_members(m, svc):
    """A service name -> [(protocol, port)]."""
    if svc in m.get("svc_groups", {}):
        out = []
        for x in m["svc_groups"][svc]["members"]:
            out.extend(svc_members(m, x))
        return out
    if svc in BUILTIN_SERVICES:
        return [BUILTIN_SERVICES[svc]]
    if svc in m["services"]:
        return [(m["services"][svc]["protocol"], m["services"][svc]["port"])]
    p_, _, port = svc.partition("/")
    return [(None if p_ == "any" else p_, None if port in ("", "any") else port)]


def nat_objects(m):
    pf, ob = {}, {}
    for r in m["nat"]:
        if not r["from"] or not r["to"]:
            continue
        proto, port = svc_members(m, r["service"])[0]
        port_s = port.replace("-", ":") if port else None
        k = 0
        for fz in r["from"]:
            for src in r["source"]:
                for dst in r["destination"]:
                    k += 1
                    tag = f"[pan-nat {r['name']} {k}]"
                    descr = f"{tag} from:{fz} to:{r['to']} svc:{r['service']} {r['description']}".strip()
                    if r["dst_xlate"]:
                        fiid = zone_of(m, fz)
                        pf[tag] = {"interface": fiid, "ipprotocol": "inet",
                                   "protocol": proto or "tcp/udp" if port else (proto or "any"),
                                   "source": src, "source_port": None, "destination": dst,
                                   "destination_port": port_s,
                                   "target": r["dst_xlate"]["address"],
                                   "local_port": (r["dst_xlate"].get("port") or port_s),
                                   "descr": descr, "disabled": r["disabled"],
                                   "associated_rule_id": ""}
                    if r["src_xlate"]:
                        tiid = zone_of(m, r["to"])
                        sx = r["src_xlate"]
                        if sx.get("interface"):
                            target = f"{zone_of(m, sx['interface'])}:ip"
                        else:
                            target = sx["address"]
                        ob[tag] = {"interface": tiid, "protocol": proto,
                                   "source": "any" if src == "any" else src, "source_port": None,
                                   "destination": dst, "destination_port": port_s,
                                   "target": target,
                                   "static_nat_port": sx["type"] == "static-ip",
                                   "descr": descr, "disabled": r["disabled"]}
    return pf, ob


def extra_objects(m, live_natmode):
    def owned(prefix):
        return lambda x: (x.get("descr") or "").startswith(prefix)

    aliases, order = {}, {}
    for n, s in m["services"].items():
        aliases[n] = {"name": n, "type": "port", "address": [s["port"].replace("-", ":")],
                      "descr": f"{SVC_PREFIX}{s['protocol']}] service {n}"}
    for n, a in m["addresses"].items():
        typ = "network" if a["type"] == "ip-netmask" and "/" in a["value"] and \
            not a["value"].endswith("/32") else "host"
        val = a["value"][:-3] if a["value"].endswith("/32") else a["value"]
        aliases[n] = {"name": n, "type": typ, "address": [val],
                      "descr": f"[pan-addr {a['type']}] {a['description']}".strip()}
    for n, g in m["addr_groups"].items():
        aliases[n] = {"name": n, "type": "network", "address": list(g["members"]),
                      "descr": f"[pan-addrgrp] {g['description']}".strip()}
        order[n] = 1
    for n, g in m["svc_groups"].items():
        ports = []
        for x in g["members"]:
            for _, p in svc_members(m, x):
                if p and p.replace("-", ":") not in ports:
                    ports.append(p.replace("-", ":"))
        aliases[n] = {"name": n, "type": "port", "address": ports,
                      "descr": f"[pan-svcgrp] members: {' '.join(g['members'])}"}
        order[n] = 1
    pf, ob = nat_objects(m)
    dns = {}
    for (proxy, entry), x in m["dns"].items():
        host, _, dom = x["domain"].partition(".")
        dns[x["domain"].lower()] = {"host": host, "domain": dom, "ip": x["address"],
                                    "descr": f"[pan-dns {proxy} {entry}]"}
    res = {mac: {"parent_id": x["iface"], "mac": mac, "ipaddr": x["ip"],
                 "descr": "[pan-dhcp] reserved by panos-pfsense"}
           for mac, x in m["dhcp_res"].items()}
    objs = {
        "alias": {"owned": owned("[pan-"), "items": aliases,
                  "order": order,
                  "order_fn": lambda x: 1 if (x.get("descr") or "").startswith(
                      ("[pan-addrgrp]", "[pan-svcgrp]")) else 0},
        "port_forward": {"owned": owned("[pan-nat "), "items": pf},
        "outbound_nat": {"owned": owned("[pan-nat "), "items": ob},
        "host_override": {"owned": owned("[pan-dns "), "items": dns},
        "dhcp_static": {"owned": owned("[pan-dhcp]"), "items": res},
        "dhcp_server": {"items": copy.deepcopy(m["dhcp"])},
    }
    settings = copy.deepcopy(m["settings"])
    if ob and settings.get("natmode") and settings["natmode"].get("mode") == "automatic":
        settings["natmode"] = {"mode": "hybrid"}
    return objs, settings


def addr_view(m, name, seen=None):
    """Resolve an alias or address object to a list of networks (for policy tests)."""
    seen = seen or set()
    if name in seen:
        return []
    seen.add(name)
    if name in m["addresses"]:
        v = m["addresses"][name]["value"]
        return [v]
    if name in m["addr_groups"]:
        out = []
        for x in m["addr_groups"][name]["members"]:
            out.extend(addr_view(m, x, seen))
        return out
    a = m["aliases"].get(name)
    if a:
        out = []
        for x in a.get("address") or []:
            out.extend(addr_view(m, x, seen) if x in m["aliases"] else [x])
        return out
    return [name]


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
            addresses[n] = {"ip-netmask": list(a.get("address") or []),
                            "comment": '"pfSense alias, read-only here"'}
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
    for n, a in m["addresses"].items():
        node = {a["type"] or "ip-netmask": a["value"]}
        if a["description"]:
            node["description"] = f'"{a["description"]}"'
        addresses[n] = node
    st = m["settings"]
    system = {}
    hn = st.get("hostname") or {}
    if hn.get("hostname"):
        system["hostname"] = hn["hostname"]
    if hn.get("domain"):
        system["domain"] = hn["domain"]
    tz = (st.get("timezone") or {}).get("timezone")
    if tz:
        system["timezone"] = tz
    ns = (st.get("dns") or {}).get("dnsserver") or []
    if ns:
        system["dns-setting"] = {"servers": dict(zip(("primary", "secondary"), ns))}
        for i, extra in enumerate(ns[2:], 3):
            system["dns-setting"]["servers"][f"pfsense-extra-{i}"] = extra
    ntp = [t["timeserver"] for t in st.get("ntp") or []]
    if ntp:
        system["ntp-servers"] = {}
        for key, addr in zip(("primary-ntp-server", "secondary-ntp-server"), ntp):
            system["ntp-servers"][key] = {"ntp-server-address": addr}
        if len(ntp) > 2:
            system["ntp-servers"]["pfsense-extra"] = ntp[2:]
    syslog = {h: {"server": h} for h in syslog_hosts(m)}
    nat = {}
    for r in m["nat"]:
        node = {"from": r["from"], "to": r["to"] or [], "source": r["source"],
                "destination": r["destination"], "service": r["service"]}
        if r["src_xlate"]:
            sx = r["src_xlate"]
            if sx.get("interface"):
                node["source-translation"] = {"dynamic-ip-and-port": {"interface-address": {
                    "interface": sx["interface"]}}}
            else:
                node["source-translation"] = {sx["type"]: {"translated-address": sx["address"]}}
        if r["dst_xlate"]:
            dx = {"translated-address": r["dst_xlate"]["address"]}
            if r["dst_xlate"].get("port"):
                dx["translated-port"] = r["dst_xlate"]["port"]
            node["destination-translation"] = dx
        if r["description"]:
            node["description"] = f'"{r["description"]}"'
        if r["disabled"]:
            node["disabled"] = "yes"
        nat[r["name"]] = node
    dhcp = {}
    for iid, d in m["dhcp"].items():
        name = m["interfaces"].get(iid, {}).get("name", iid)
        srv = {"mode": "enabled" if d.get("enable") else "disabled"}
        if d.get("range_from"):
            srv["ip-pool"] = [f"{d['range_from']}-{d['range_to']}"]
        opt = {}
        if d.get("gateway"):
            opt["gateway"] = d["gateway"]
        if d.get("dnsserver"):
            opt["dns"] = dict(zip(("primary", "secondary"), d["dnsserver"]))
        if d.get("domain"):
            opt["dns-suffix"] = d["domain"]
        if d.get("defaultleasetime"):
            opt["lease"] = {"timeout": d["defaultleasetime"] // 60}
        if opt:
            srv["option"] = opt
        res = {x["ip"]: {"mac": mac} for mac, x in m["dhcp_res"].items() if x["iface"] == iid}
        if res:
            srv["reserved"] = res
        dhcp[name] = {"server": srv}
    proxies = {}
    for (proxy, entry), x in m["dns"].items():
        proxies.setdefault(proxy, {"static-entries": {}})["static-entries"][entry] = {
            "domain": x["domain"], "address": x["address"]}
    tree = {"deviceconfig": {"system": system}} if system else {}
    if syslog:
        tree["shared"] = {"log-settings": {"syslog": {"pfsense": {"server": syslog}}}}
    tree.update({
        "network": {"interface": {"ethernet": eth},
                    "virtual-router": {"default": {"routing-table": {"ip": {"static-route": routes}}}}},
        "zone": zones,
        "address": addresses,
        "address-group": {n: {"static": g["members"]} for n, g in m["addr_groups"].items()},
        "service": services,
        "service-group": {n: {"members": g["members"]} for n, g in m["svc_groups"].items()},
        "rulebase": {"security": {"rules": rules}, "nat": {"rules": nat}},
    })
    if dhcp:
        tree["network"]["dhcp"] = {"interface": dhcp}
    if proxies:
        tree["network"]["dns-proxy"] = proxies
    return tree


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
                   [(n, "pfSense alias") for n, a in m["aliases"].items()
                    if a.get("type") in ("host", "network")] + \
                   [(n, "address object") for n in m["addresses"]] + \
                   [(n, "address group") for n in m["addr_groups"]]
        if attr == "service":
            return [(n, "predefined") for n in BUILTIN_SERVICES] + \
                   [(n, "service object") for n in m["services"]] + \
                   [(n, "service group") for n in m["svc_groups"]]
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


class NatAttrs:
    """Pairs after 'set rulebase nat rules NAME'."""
    ATTRS = [("description", "Description"), ("destination", "Original destination address"),
             ("destination-translation", "Translate the destination (port forward)"),
             ("disabled", "Disable the rule"), ("from", "Source zone"),
             ("service", "Original service (one)"), ("source", "Original source address"),
             ("source-translation", "Translate the source (outbound NAT)"),
             ("to", "Destination zone (before translation)")]

    def __init__(self, shell):
        self.shell = shell
        self.rule = RuleAttrs(shell)

    @staticmethod
    def text(a, x):
        if a == "source-translation":
            if x is None:
                return "source-translation none"
            if x.get("interface"):
                return f"source-translation dynamic-ip-and-port interface-address interface {x['interface']}"
            return f"source-translation {x['type']} translated-address {x['address']}"
        if a == "destination-translation":
            s = f"destination-translation translated-address {x['address']}"
            return s + (f" translated-port {x['port']}" if x.get("port") else "")
        if isinstance(x, list):
            return f"{a} [ {' '.join(x)} ]"
        return f'{a} "{x}"' if a == "description" else f"{a} {x}"

    def _xlate(self, a, toks, i):
        """Parse a translation block. Returns (value, next index) or raises _Open(options)."""
        def need(opts):
            raise _Open(opts)

        def word(j, opts):
            if j >= len(toks):
                need(opts)
            return toks[j]
        if a == "source-translation":
            w = core.match_keyword(word(i, [("dynamic-ip-and-port", "Many to one, port translated"),
                                            ("static-ip", "One to one"), ("none", "No translation")]),
                                   ["dynamic-ip-and-port", "static-ip", "none"])
            if w is None:
                raise CliError("invalid", i)
            if w == "none":
                return None, i + 1
            if w == "static-ip":
                if core.match_keyword(word(i + 1, [("translated-address", "Address to use")]),
                                      ["translated-address"]) is None:
                    raise CliError("invalid", i + 1)
                ip = word(i + 2, [("A.B.C.D", "")])
                if not parse_ip(ip):
                    raise CliError("invalid", i + 2)
                return {"type": "static-ip", "address": ip}, i + 3
            w2 = core.match_keyword(word(i + 1, [("interface-address", "Use an interface's address"),
                                                ("translated-address", "Use this address")]),
                                    ["interface-address", "translated-address"])
            if w2 is None:
                raise CliError("invalid", i + 1)
            if w2 == "translated-address":
                ip = word(i + 2, [("A.B.C.D", "")])
                if not parse_ip(ip):
                    raise CliError("invalid", i + 2)
                return {"type": "dynamic-ip-and-port", "address": ip}, i + 3
            if core.match_keyword(word(i + 2, [("interface", "Interface")]), ["interface"]) is None:
                raise CliError("invalid", i + 2)
            ifn = word(i + 3, [(it["name"], "") for it in self.shell.cand["interfaces"].values()])
            return {"type": "dynamic-ip-and-port", "interface": ifn}, i + 4
        if core.match_keyword(word(i, [("translated-address", "Internal address")]),
                              ["translated-address"]) is None:
            raise CliError("invalid", i)
        ip = word(i + 1, [("A.B.C.D", "")])
        if not parse_ip(ip):
            raise CliError("invalid", i + 1)
        out, j = {"address": ip, "port": None}, i + 2
        if j < len(toks) and core.match_keyword(toks[j], ["translated-port"]):
            port = word(j + 1, [("<1-65535>", "")])
            if not port.isdigit():
                raise CliError("invalid", j + 1)
            out["port"], j = port, j + 2
        return out, j

    def _walk(self, toks):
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
            if a in ("source-translation", "destination-translation"):
                try:
                    val, i = self._xlate(a, toks, i)
                except _Open as e:
                    return pairs, e.opts, True
                pairs.append((a, val, i - 1))
                continue
            if i >= len(toks):
                opts = self.rule.values(a)
                if a in ("from", "source", "destination"):
                    opts = opts + [("[", "start a list")]
                return pairs, opts, True
            tok = toks[i]
            if tok == "[" and a in ("from", "source", "destination"):
                vals = []
                i += 1
                while i < len(toks) and toks[i] != "]":
                    vals.append(toks[i])
                    i += 1
                if i >= len(toks):
                    return pairs, self.rule.values(a) + [("]", "end the list")], True
                i += 1
                pairs.append((a, vals, i - 1))
                continue
            if a == "description":
                pairs.append((a, tok.strip('"'), i))
            elif a == "disabled":
                w = core.match_keyword(tok, ["yes", "no"])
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
                and w not in ("A.B.C.D/N", "A.B.C.D", "VALUE", "<Enter>", "<1-65535>")]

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


class _Open(Exception):
    def __init__(self, opts):
        self.opts = opts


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
    ["rulebase", "nat", "rules", "<nat>"],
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
        if kind == "<nat>":
            return [r["name"] for r in m["nat"]]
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



# Commands from the PAN-OS CLI reference that have no pfSense equivalent.
_NO_APPID = "pfSense has no App-ID or content subscriptions."
_NO_PANORAMA = "there is no Panorama or log collector."
SHOW_NA = [
    ("user", "User-ID", "pfSense has no User-ID."),
    ("threat", "Threat database", _NO_APPID),
    ("url-cloud", "URL filtering cloud", _NO_APPID),
    ("wildfire", "WildFire", _NO_APPID),
    ("global-protect-gateway", "GlobalProtect", "use 'show vpn' for IPsec; OpenVPN is in the GUI."),
    ("global-protect-satellite", "GlobalProtect", "not available."),
    ("panorama-status", "Panorama", _NO_PANORAMA),
    ("panorama-certificates", "Panorama", _NO_PANORAMA),
    ("log-collector", "Log collector", _NO_PANORAMA),
    ("log-collector-group", "Log collector group", _NO_PANORAMA),
    ("collector-messages", "Collector messages", _NO_PANORAMA),
    ("devicegroups", "Device groups", _NO_PANORAMA),
    ("devices", "Managed devices", _NO_PANORAMA),
    ("templates", "Templates", _NO_PANORAMA),
    ("device-messages", "Device messages", _NO_PANORAMA),
    ("qos", "QoS", "use the pfSense traffic shaper in the GUI."),
    ("pbf", "Policy-based forwarding", "pfSense does this with a gateway on a rule (GUI)."),
    ("zone-protection", "Zone protection", "not available."),
    ("dos-protection", "DoS protection", "not available."),
    ("statistics", "Statistics", "use 'show counter global'."),
    ("query", "Queries", "not available."),
    ("report", "Reports", "not available."),
    ("rule-use", "Rule use", "not available."),
    ("object", "Objects", "use 'show' in configure mode."),
    ("vlan", "VLANs", "VLANs are in Interfaces > Assignments > VLANs."),
    ("virtual-wire", "Virtual wires", "not available."),
    ("pppoe", "PPPoE", "not available."),
    ("location", "Location", "not available."),
    ("fips-mode", "FIPS mode", "not available."),
    ("chassis-ready", "Chassis", "not available."),
    ("commit-locks", "Commit locks", "there are no commit locks."),
    ("config-locks", "Config locks", "there are no config locks."),
    ("management-clients", "Management clients", "use 'show admins'."),
    ("sslmgr-store", "SSL manager", "certificates are in System > Cert. Manager."),
    ("authentication", "Authentication", "not available."),
    ("dlc-query-state", "DLC", _NO_PANORAMA),
    ("dlc-query-ui", "DLC", _NO_PANORAMA),
    ("migration-log", "Migration log", "not available."),
    ("logging-status", "Logging status", _NO_PANORAMA),
    ("resource", "Resource limits", "use 'show system resources'."),
]
REQUEST_NA = [
    ("license", "Licenses", "pfSense CE has no licenses."),
    ("content", "Content updates", _NO_APPID),
    ("anti-virus", "Antivirus updates", _NO_APPID),
    ("wildfire", "WildFire", _NO_APPID),
    ("url-filtering", "URL filtering", _NO_APPID),
    ("data-filtering", "Data filtering", _NO_APPID),
    ("high-availability", "HA requests", "use Status > CARP in the GUI."),
    ("certificate", "Certificates", "use System > Cert. Manager."),
    ("config-backup", "Config backup", "use Diagnostics > Backup & Restore."),
    ("config-lock", "Config lock", "there are no config locks."),
    ("commit-lock", "Commit lock", "there are no commit locks."),
    ("master-key", "Master key", "not available."),
    ("password-hash", "Password hash", "not available."),
    ("password-change-history", "Password history", "not available."),
    ("global-protect-client", "GlobalProtect", "not available."),
    ("global-protect-gateway", "GlobalProtect", "not available."),
    ("global-protect-portal", "GlobalProtect", "not available."),
    ("global-protect-satellite", "GlobalProtect", "not available."),
    ("device-registration", "Registration", _NO_PANORAMA),
    ("batch", "Batch", _NO_PANORAMA),
    ("push-report-definitions", "Reports", _NO_PANORAMA),
    ("log-fwd-ctrl", "Log forwarding", _NO_PANORAMA),
    ("quota-enforcement", "Quota", _NO_PANORAMA),
    ("acknowledge", "Acknowledge", "not available."),
    ("last-acknowledge-time", "Acknowledge", "not available."),
    ("analyze-shared-policy", "Policy analysis", _NO_PANORAMA),
    ("device-status", "Device status", "not available."),
    ("dhcp", "DHCP requests", "renew DHCP in Status > Interfaces."),
    ("stats", "Stats", "not available."),
    ("support", "Support", "not available."),
]
OP_NA = [
    ("debug", "Debug", "pfSense has no debug switches through its API; see 'show log system'."),
    ("ftp", "FTP", "files are not exchanged this way; use 'save config to' in configure mode."),
    ("scp", "SCP", "use 'save config to FILE' in configure mode."),
    ("tftp", "TFTP", "use 'save config to FILE' in configure mode."),
    ("grep", "Grep", "use '| match' after a command."),
    ("less", "Less", "there are no files on the firewall to read here."),
    ("ls", "List files", "there are no files on the firewall to read here."),
    ("tail", "Tail", "use 'show log system'."),
    ("tcpdump", "Packet capture", "use Diagnostics > Packet Capture in the GUI."),
    ("view-pcap", "View captures", "use Diagnostics > Packet Capture in the GUI."),
    ("ssh", "SSH to a host", "not available."),
    ("schedule", "Schedule", "not available."),
    ("target", "Target device", _NO_PANORAMA),
    ("commit-all", "Commit to devices", _NO_PANORAMA),
    ("diff-all", "Diff all", _NO_PANORAMA),
    ("delete", "Delete files", "there are no files on the firewall to delete here."),
]
SHARED_NA = [("admin-role", "Admin roles"), ("authentication-profile", "Auth profiles"),
             ("authentication-sequence", "Auth sequences"), ("botnet", "Botnet"),
             ("certificate", "Certificates"), ("certificate-profile", "Cert profiles"),
             ("email-scheduler", "Email scheduler"), ("local-user-database", "Local users"),
             ("override", "Override"), ("pdf-summary-report", "PDF reports"),
             ("post-rulebase", "Post rules"), ("pre-rulebase", "Pre rules"),
             ("report-group", "Report groups"), ("reports", "Reports"),
             ("response-page", "Response pages"), ("server-profile", "Server profiles"),
             ("ssl-decrypt", "SSL decryption")]
NETWORK_NA = [
    ("ike", "IKE gateways", "IPsec is configured in VPN > IPsec in the GUI; see 'show vpn'."),
    ("tunnel", "Tunnels", "IPsec is configured in VPN > IPsec in the GUI."),
    ("qos", "QoS", "use the pfSense traffic shaper in the GUI."),
    ("shared-gateway", "Shared gateways", "there are no vsys."),
    ("virtual-wire", "Virtual wires", "not available."),
    ("vlan", "VLANs", "VLANs are in Interfaces > Assignments > VLANs."),
    ("profiles", "Network profiles", "not available."),
]
SET_NA = [
    ("application", "Applications", _NO_APPID), ("application-filter", "App filters", _NO_APPID),
    ("application-group", "App groups", _NO_APPID),
    ("captive-portal", "Captive portal", "use Services > Captive Portal."),
    ("device-group", "Device groups", _NO_PANORAMA), ("display-name", "Display name", "not available."),
    ("email-scheduler", "Email scheduler", "not available."),
    ("external-list", "External lists", "use a URL table alias in the GUI."),
    ("global-protect", "GlobalProtect", "not available."),
    ("group-mapping", "Group mapping", "pfSense has no User-ID."),
    ("log-collector", "Log collector", _NO_PANORAMA), ("log-collector-group", "Collector groups", _NO_PANORAMA),
    ("mgt-config", "Admin accounts", "manage users in System > User Manager."),
    ("ocsp-responder", "OCSP responder", "not available."), ("panorama", "Panorama", _NO_PANORAMA),
    ("pdf-summary-report", "PDF reports", "not available."),
    ("profile-group", "Profile groups", _NO_APPID), ("profiles", "Security profiles", _NO_APPID),
    ("region", "Regions", "not available."), ("report-group", "Report groups", "not available."),
    ("reports", "Reports", "not available."), ("schedule", "Schedules", "use Firewall > Schedules."),
    ("setting", "Settings", "not available."), ("template", "Templates", _NO_PANORAMA),
    ("threats", "Threats", _NO_APPID), ("ts-agent", "Terminal server agent", "pfSense has no User-ID."),
    ("url-admin-override", "URL override", _NO_APPID), ("url-content-types", "URL types", _NO_APPID),
    ("user-id-agent", "User-ID agent", "pfSense has no User-ID."),
    ("user-id-agent-sequence", "User-ID", "pfSense has no User-ID."),
    ("user-id-collector", "User-ID", "pfSense has no User-ID."),
    ("vsys", "Virtual systems", "pfSense has one system."),
    ("zone", "Zones", "zones are pfSense interfaces already; see 'run show interface all'."),
]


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
        self.started = dt.datetime.now().strftime("%Y/%m/%d %H:%M:%S")
        self.base = pan_model(self.live)
        self.cand = copy.deepcopy(self.base)
        self.load_version = None
        self.op_root = self._op_tree()
        self.cfg_root = self._cfg_tree()
        self._extend_op(self.op_root)
        self._extend_cfg(self.cfg_root)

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
            kw("request", "Make system-level requests", None),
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
                  arg("line", "Description", self.commit_cmd))),
            kw("revert", "Revert the candidate configuration", None,
               kw("config", "Discard all uncommitted changes", self.revert)),
            kw("run", "Run an operational-mode command", None, arg("line", "Command")),
            kw("exit", "Exit from configuration mode", self.exit_cfg),
            kw("quit", "Exit from configuration mode", self.exit_cfg),
        )

    # -- tree extensions ------------------------------------------------------
    @staticmethod
    def _child(node, word):
        return next(c for c in node.children if c.word == word)

    def _na(self, word, help_, reason):
        f = self.not_here(reason)
        return kw(word, help_, f, arg("line", "", f), hidden=True)

    def _opts_tree(self, spec, func, required_last=None):
        """Options in any order: spec = [(word, help, ptype, arg help)]. Every arg node can
        finish the command when required_last is None; otherwise only after required_last."""
        def build(left):
            out = []
            for w, h, pt, ah in spec:
                if w not in left:
                    continue
                rest = left - {w}
                if w == required_last:
                    out.append(kw(w, h, None, arg(pt, ah, func, *build(rest) if False else [])))
                else:
                    out.append(kw(w, h, None, arg(pt, ah, func if required_last is None else None,
                                                   *build(rest))))
            return out
        return build({w for w, *_ in spec})

    def _extend_op(self, root):
        show = self._child(root, "show")
        system = self._child(show, "system")
        system.add(kw("resources", "Show system resources (CPU, memory, services)", self.show_resources),
                   kw("environmentals", "Show temperature", self.show_env),
                   kw("disk-space", "Show disk use", self.show_disk),
                   kw("services", "Show pfSense services", self.show_services),
                   kw("software", "Show software version", None,
                      kw("status", "Installed version", self.show_software)))
        routing = self._child(show, "routing")
        routing.add(kw("summary", "Route counts", self.show_routing_summary))
        running = self._child(show, "running")
        running.add(kw("nat-policy", "Show running NAT policy", self.show_nat))
        show.add(
            kw("log", "Show logs", None,
               kw("system", "System log (last 100 lines)", self.show_log),
               kw("traffic", "Traffic log from pfSense filter logging (newest first)", self.show_log,
                  arg("line", "Query: src in IP | dst in IP | sport equal N | dport equal N | "
                              "action equal allow|deny | rule equal NAME", self.show_log)),
               kw("config", "Configuration change log (pfSense config history)",
                  self.show_log_config)),
            kw("session", "Show session information", None,
               kw("all", "All sessions (first 200)", self.show_sessions),
               kw("id", "One session", None, arg("num:0-9999999", "Session id", self.show_session_id)),
               kw("info", "Session table summary", self.show_session_info)),
            kw("arp", "Show ARP information", None,
               kw("all", "All interfaces", self.show_arp),
               arg("word", "pfSense interface name", self.show_arp, display="NAME")),
            kw("mac", "Show MAC addresses", None, kw("all", "All", self.show_mac)),
            kw("neighbor", "Show IPv6 neighbors", None,
               kw("interface", "Interfaces", None, kw("all", "All", self.show_neighbor))),
            kw("ntp", "Show NTP state", self.show_ntp),
            kw("counter", "Show counters", None,
               kw("global", "pf packet filter counters", self.show_counter)),
            kw("dhcp", "Show DHCP information", None,
               kw("server", "DHCP server", None,
                  kw("lease", "Leases", self.show_dhcp_lease,
                     kw("all", "All interfaces", self.show_dhcp_lease)),
                  kw("settings", "Server settings", self.show_dhcp_cfg))),
            kw("dns-proxy", "Show DNS proxy information", None,
               kw("static-entries", "Static entries (DNS Resolver host overrides)",
                  self.show_dns_proxy)),
            kw("high-availability", "Show HA (CARP) state", None,
               kw("state", "HA state", self.show_ha), kw("all", "HA state", self.show_ha)),
            kw("vpn", "Show IPsec VPN state", None,
               kw("ike-sa", "IKE security associations", self.show_vpn),
               kw("ipsec-sa", "IPsec security associations", self.show_vpn),
               kw("flow", "IPsec tunnels", self.show_vpn)),
            kw("admins", "Show logged-in administrators", self.show_admins),
            kw("cli", "Show CLI information", None, kw("info", "CLI settings", self.show_cli_info)),
            kw("operational-mode", "Show the operational mode", self.show_opmode),
        )
        for w, h, r in SHOW_NA:
            show.add(self._na(w, h, r))
        cli = self._child(self._child(root, "set"), "cli")
        cli.add(kw("pager", "Page output with --More--", None,
                   kw("on", "On", self.set_pager), kw("off", "Off", self.set_pager)),
                kw("terminal", "Terminal size", None,
                   kw("height", "Lines per page", None, arg("num:1-500", "Lines", self.set_term)),
                   kw("width", "Columns", None, arg("num:40-500", "Columns", self.set_term))))
        opset = self._child(root, "set")
        for w, h, r in [("clock", "Set the clock", "pfSense sets its clock by NTP: "
                         "set deviceconfig system ntp-servers in configure mode."),
                        ("password", "Change your password", "your access is the REST API key."),
                        ("system", "System settings", "use configure mode for system settings."),
                        ("session", "Session settings", "pfSense session timeouts are in "
                         "System > Advanced > Firewall & NAT."),
                        ("management-server", "Management server settings", "not available."),
                        ("panorama", "Panorama settings", "there is no Panorama."),
                        ("serial-number", "Serial number", "not available."),
                        ("ssh-authentication", "SSH keys", "set SSH keys in System > User Manager."),
                        ("data-access-password", "Data access password", "not available."),
                        ("application", "Application settings", "pfSense has no App-ID.")]:
            opset.add(self._na(w, h, r))
        req = self._child(root, "request")
        req.add(kw("restart", "Restart", None, kw("system", "Reboot the firewall", self.restart)),
                kw("shutdown", "Shut down", None, kw("system", "Halt the firewall", self.shutdown)),
                kw("system", "System requests", None,
                   kw("software", "Software", None, kw("info", "Installed version", self.show_software),
                      kw("check", "Check for updates", self.not_here(
                          "check for updates in System > Update in the GUI.")))),
                kw("tech-support", "Tech support", None,
                   kw("dump", "Print system information", self.tech_support)))
        for w, h, r in REQUEST_NA:
            req.add(self._na(w, h, r))
        host = ("host", "Host to reach", "word", "IP address or host name")
        root.add(
            kw("ping", "Ping a host from the firewall", None, *self._opts_tree(
                [("count", "Number of pings", "num:1-100", "Count"),
                 ("source", "Source address or interface", "word", "IP or interface"),
                 host], self.ping, required_last="host")),
            kw("traceroute", "Trace the route to a host", None, *self._opts_tree(
                [("source", "Source address or interface", "word", "IP or interface"),
                 host], self.traceroute, required_last="host")),
            kw("clear", "Clear runtime parameters", None,
               kw("session", "Clear sessions (pfSense states)", None,
                  kw("all", "All sessions", self.clear_session,
                     kw("filter", "Only sessions matching", None,
                        arg("line", "source IP [destination IP]", self.clear_session_filter))),
                  kw("id", "One session", None, arg("num:0-9999999", "Session id", self.clear_session)))),
            kw("test", "Test the configuration", None,
               kw("security-policy-match", "Which rule matches this traffic", None,
                  *self._opts_tree([("from", "Source zone", "word", "Zone"),
                                    ("to", "Destination zone", "word", "Zone"),
                                    ("source", "Source IP", "ip", "Source IP"),
                                    ("destination", "Destination IP", "ip", "Destination IP"),
                                    ("protocol", "IP protocol number", "num:1-255", "6 tcp, 17 udp, 1 icmp"),
                                    ("destination-port", "Destination port", "num:1-65535", "Port")],
                                   self.test_policy)),
               kw("routing", "Routing tests", None,
                  kw("fib-lookup", "Route lookup", None,
                     kw("virtual-router", "Virtual router", None,
                        kw("default", "The only one", None,
                           kw("ip", "Destination", None, arg("ip", "Destination IP", self.test_fib))))))),
            kw("netstat", "Network statistics on the firewall", None,
               kw("route", "Routing table", None, kw("yes", "Yes", self.netstat)),
               kw("all", "All sockets", None, kw("yes", "Yes", self.netstat))),
        )
        for w, h, r in OP_NA:
            root.add(self._na(w, h, r))

    def _extend_cfg(self, root):
        set_, del_ = self._child(root, "set"), self._child(root, "delete")
        sysset = kw("system", "System settings", None,
                    kw("hostname", "Hostname", None, arg("word", "Hostname", self.set_sys, display="NAME")),
                    kw("domain", "Domain", None, arg("word", "Domain", self.set_sys, display="NAME")),
                    kw("timezone", "Time zone (America/Denver, UTC, ...)", None,
                       arg("word", "Time zone", self.set_sys, display="NAME")),
                    kw("dns-setting", "DNS servers", None,
                       kw("servers", "Servers", None,
                          kw("primary", "Primary DNS server", None, arg("ip", "IP", self.set_dns)),
                          kw("secondary", "Secondary DNS server", None, arg("ip", "IP", self.set_dns)))),
                    kw("ntp-servers", "NTP servers", None,
                       *[kw(w, h, None, kw("ntp-server-address", "Address", None,
                                           arg("word", "IP or host name", self.set_ntp, display="ADDRESS")))
                         for w, h in (("primary-ntp-server", "Primary"),
                                      ("secondary-ntp-server", "Secondary"))]))
        sysdel = kw("system", "System settings", None,
                    kw("hostname", "Reset to pfSense", self.del_sys),
                    kw("domain", "Reset to home.arpa", self.del_sys),
                    kw("timezone", "Reset to UTC", self.del_sys),
                    kw("dns-setting", "DNS servers", None,
                       kw("servers", "Servers", None,
                          kw("primary", "Primary", self.del_dns), kw("secondary", "Secondary", self.del_dns))),
                    kw("ntp-servers", "NTP servers", None,
                       kw("primary-ntp-server", "Primary", self.del_ntp),
                       kw("secondary-ntp-server", "Secondary", self.del_ntp)))
        devna = [("setting", "Device settings", "pfSense advanced settings are in System > Advanced."),
                 ("high-availability", "HA settings", "set CARP and pfsync in System > High Avail. Sync.")]
        set_.add(kw("deviceconfig", "Device configuration", None, sysset,
                    *[self._na(w, h, r) for w, h, r in devna]))
        del_.add(kw("deviceconfig", "Device configuration", None, sysdel))
        set_.add(kw("shared", "Shared objects", None,
                    kw("log-settings", "Log settings", None,
                       kw("syslog", "Syslog server profiles", None,
                          arg("word", "Profile name", None,
                              kw("server", "Server", None,
                                 arg("word", "Server name", None,
                                     kw("server", "Server address", None,
                                        arg("word", "IP or host name", self.set_syslog,
                                            display="ADDRESS")), display="NAME")),
                              display="NAME"))),
                    *[self._na(w, h, "not available on pfSense.") for w, h in SHARED_NA]))
        del_.add(kw("shared", "Shared objects", None,
                    kw("log-settings", "Log settings", None,
                       kw("syslog", "Syslog server profiles", None,
                          arg("word", "Profile name", self.del_syslog,
                              kw("server", "Server", None,
                                 arg("word", "Server address", self.del_syslog, display="ADDRESS")),
                              display="NAME")))))
        set_.add(kw("address", "Address objects (pfSense aliases)", None,
                    arg("word", "Address name", None,
                        *[kw(w, h, None, arg("word", ah, self.set_address, display=d))
                          for w, h, ah, d in (("ip-netmask", "IP address or network", "10.1.1.1 or 10.1.0.0/16", "VALUE"),
                                              ("ip-range", "IP range", "A.B.C.D-A.B.C.D", "RANGE"),
                                              ("fqdn", "Host name", "Host name", "FQDN"))],
                        kw("description", "Description", None, arg("line", "Text", self.set_address)),
                        display="NAME")),
                 kw("address-group", "Address groups (nested pfSense aliases)", None,
                    arg("word", "Group name", None,
                        arg("line", "static [ member ... ]", self.set_addr_group), display="NAME")),
                 kw("service-group", "Service groups", None,
                    arg("word", "Group name", None,
                        arg("line", "members [ service ... ]", self.set_svc_group), display="NAME")))
        del_.add(kw("address", "Address objects", None,
                    arg("word", "Address name", self.del_obj("addr_del", "address"), display="NAME")),
                 kw("address-group", "Address groups", None,
                    arg("word", "Group name", self.del_obj("addrgrp_del", "address-group"), display="NAME")),
                 kw("service-group", "Service groups", None,
                    arg("word", "Group name", self.del_obj("svcgrp_del", "service-group"), display="NAME")))
        # rulebase nat
        nat = arg("word", "NAT rule name", None, display="NAME")
        nat.add(custom("attrs", "", NatAttrs(self), self.set_nat))
        self._child(self._child(set_, "rulebase"), "security")
        self._child(set_, "rulebase").add(kw("nat", "NAT policy", None, kw("rules", "NAT rules", None, nat)))
        self._child(del_, "rulebase").add(kw("nat", "NAT policy", None, kw("rules", "NAT rules", None,
                                          arg("word", "NAT rule name", self.del_nat, display="NAME"))))
        mv = self._child(root, "move")
        self._child(mv, "rulebase").add(kw("nat", "NAT policy", None, kw("rules", "NAT rules", None,
                                       arg("word", "NAT rule name", None,
                                           kw("top", "Top", self.move_nat),
                                           kw("bottom", "Bottom", self.move_nat), display="NAME"))))
        for w in ("rulebase",):
            rb = self._child(set_, w)
            for x, h in (("pbf", "Policy-based forwarding"), ("qos", "QoS policy"),
                         ("decryption", "SSL decryption"), ("application-override", "App override"),
                         ("captive-portal", "Captive portal"), ("dos", "DoS policy")):
                rb.add(self._na(x, h, "this policy type has no pfSense equivalent here."))
        # network: dhcp and dns-proxy
        net_set = self._child(set_, "network")
        ifarg = arg("word", "pfSense interface", None, display="NAME")
        srv = kw("server", "DHCP server", None,
                 kw("ip-pool", "Address pool", None, arg("word", "A.B.C.D-A.B.C.D", self.set_dhcp, display="RANGE")),
                 kw("mode", "Server mode", None, *[kw(w, w, self.set_dhcp) for w in ("enabled", "disabled", "auto")]),
                 kw("option", "Options", None,
                    kw("gateway", "Default gateway", None, arg("ip", "Gateway", self.set_dhcp)),
                    kw("dns", "DNS servers", None,
                       kw("primary", "Primary", None, arg("ip", "IP", self.set_dhcp)),
                       kw("secondary", "Secondary", None, arg("ip", "IP", self.set_dhcp))),
                    kw("dns-suffix", "Domain", None, arg("word", "Domain", self.set_dhcp, display="NAME")),
                    kw("lease", "Lease", None,
                       kw("timeout", "Minutes", None, arg("num:1-100000", "Minutes", self.set_dhcp)))),
                 kw("reserved", "Reservations", None,
                    arg("ip", "Reserved address", None,
                        kw("mac", "MAC address", None, arg("word", "00:11:22:33:44:55", self.set_dhcp_res,
                                                         display="MAC")))))
        ifarg.add(srv)
        net_set.add(kw("dhcp", "DHCP", None, kw("interface", "Interface", None, ifarg)),
                    kw("dns-proxy", "DNS proxy (DNS Resolver host overrides)", None,
                       arg("word", "Proxy name", None,
                           kw("static-entries", "Static entries", None,
                              arg("word", "Entry name", None,
                                  kw("domain", "Host name", None,
                                     arg("word", "host.example.com", None,
                                         kw("address", "Addresses", None,
                                            arg("line", "[ A.B.C.D ... ]", self.set_dns_entry)),
                                         display="FQDN")), display="NAME")), display="NAME")))
        for w, h, r in NETWORK_NA:
            net_set.add(self._na(w, h, r))
        net_del = self._child(del_, "network")
        net_del.add(kw("dhcp", "DHCP", None, kw("interface", "Interface", None,
                       arg("word", "pfSense interface", None,
                           kw("server", "Server", None, kw("reserved", "Reservation", None,
                              arg("ip", "Reserved address", self.del_dhcp_res))), display="NAME"))),
                    kw("dns-proxy", "DNS proxy", None,
                       arg("word", "Proxy name", self.del_dns_entry,
                           kw("static-entries", "Static entries", None,
                              arg("word", "Entry name", self.del_dns_entry, display="NAME")),
                           display="NAME")))
        for w, h, r in SET_NA:
            set_.add(self._na(w, h, r))
        root.add(kw("check", "Check pending changes", None,
                    kw("pending-changes", "Are there uncommitted changes", self.check_pending)),
                 kw("save", "Save the candidate configuration to a file", None,
                    kw("config", "Configuration", None,
                       kw("to", "File on this computer", None, arg("word", "Path", self.save_config,
                                                                   display="FILE")))),
                 kw("load", "Load configuration", None,
                    kw("config", "Configuration", None,
                       kw("from", "A set-format file on this computer", None,
                          arg("word", "Path", self.load_config, display="FILE")),
                       kw("version", "A committed configuration version (job ID)", None,
                          arg("num:1-99999", "Version, from 'run show jobs all'",
                              self.load_config_version)))),
                 self._na("copy", "Copy configuration", "copying between vsys and templates is not available."),
                 self._na("override", "Override template values", "there are no templates."))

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
        s = self._system()
        st = self.live["settings"]
        self.p(f"hostname: {self.host}")
        self.p(f"domain: {(st.get('hostname') or {}).get('domain') or ''}")
        self.p(f"uptime: {s.get('uptime', 'unknown')}")
        self.p(f"model: {s.get('platform') or 'pfSense'}")
        self.p(f"serial: {s.get('serial') or 'unknown'}")
        self.p(f"sw-version: pfSense {self.live['version']}")
        self.p(f"time-zone: {(st.get('timezone') or {}).get('timezone') or 'unknown'}")
        self.p(f"cli: panos-pfsense {VERSION}")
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
        if self.load_version:
            n, mark = self.load_version
            ids = [e["id"] for e in self.committer.journal()]
            later = [(i, e) for i, e in enumerate(self.committer.journal(), 1)
                     if i > ids.index(mark) + 1 and e["state"] in ("committed", "unconfirmed")]
            self.p(f"Candidate is config version {n}. Commit reverts these later jobs:")
            for i, e in reversed(later):
                for c in e["commands"]:
                    self.p(f"  job {i}: {c}")
            return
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
        self.p(f"{'Enqueued':<22}{'Dequeued':<11}{'ID':>5}  {'Type':<10}{'Status':<7}{'Result':<7}"
               f"{'Completed':<11}Details")
        self.p("-" * 110)
        for n, e in reversed(list(enumerate(entries, 1))):
            t = e["time"][:19].replace("-", "/").replace("T", " ")
            det = e.get("comment") or ""
            if e["state"] in ("rolled-back", "rollback-failed"):
                det = (det + "; " if det else "") + f"reverted ({e.get('rollback_reason', '')})"
            self.p(f"{t:<22}{t[11:]:<11}{n:>5}  {'Commit':<10}{'FIN':<7}"
                   f"{'OK' if e['state'] != 'rollback-failed' else 'FAIL':<7}{t[11:]:<11}"
                   f"{e['user']}: {det}"[:200])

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
        n = len(self.ops) + (1 if self.load_version else 0)
        self.load_version = None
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

    # -- deviceconfig / log-settings (staged) ------------------------------
    def set_sys(self, v, k):
        field = k[-1]
        val = v[0]
        if field == "hostname" and not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", val):
            raise CliError("Invalid hostname: letters, digits and '-' only (the domain is separate).")
        if field == "domain" and not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", val):
            raise CliError("Invalid domain name.")
        if field == "timezone" and not re.fullmatch(r"[A-Za-z0-9_+/-]{2,40}", val):
            raise CliError("Use a time zone name such as America/Denver or UTC.")
        if field == "timezone" and val.upper() == "UTC":
            val = "Etc/UTC"
        key = "timezone" if field == "timezone" else "hostname"
        self.stage({"kind": "sys_set", "key": key, "field": field, "value": val},
                   f"set deviceconfig system {field} {v[0]}")

    def del_sys(self, v, k):
        field = k[-1]
        default = {"hostname": "pfSense", "domain": "home.arpa", "timezone": "Etc/UTC"}[field]
        key = "timezone" if field == "timezone" else "hostname"
        self.stage({"kind": "sys_set", "key": key, "field": field, "value": default},
                   f"delete deviceconfig system {field}")

    def set_dns(self, v, k):
        idx = 0 if "primary" in k else 1
        self.stage({"kind": "slot_set", "key": "dns", "idx": idx, "value": v[0]},
                   f"set deviceconfig system dns-setting servers {k[-1]} {v[0]}")

    def del_dns(self, v, k):
        idx = 0 if "primary" in k else 1
        self.stage({"kind": "slot_del", "key": "dns", "idx": idx},
                   f"delete deviceconfig system dns-setting servers {k[-1]}")

    def set_ntp(self, v, k):
        if not HOST_RE.fullmatch(v[0]):
            raise CliError("Invalid NTP server address.")
        idx = 0 if "primary-ntp-server" in k else 1
        which = "primary-ntp-server" if idx == 0 else "secondary-ntp-server"
        self.stage({"kind": "slot_set", "key": "ntp", "idx": idx, "value": v[0]},
                   f"set deviceconfig system ntp-servers {which} ntp-server-address {v[0]}")

    def del_ntp(self, v, k):
        idx = 0 if "primary-ntp-server" in k else 1
        self.stage({"kind": "slot_del", "key": "ntp", "idx": idx},
                   f"delete deviceconfig system ntp-servers {k[-1]}")

    def set_syslog(self, v, k):
        profile, name, addr = v[0], v[1], v[2]
        if not HOST_RE.fullmatch(addr):
            raise CliError("Invalid syslog server address.")
        if name != addr:
            self.p(f"Note: pfSense keeps only addresses, so this server shows as '{addr}'.")
        self.stage({"kind": "log_add", "server": addr},
                   f"set shared log-settings syslog {profile} server {name} server {addr}")

    def del_syslog(self, v, k):
        if len(v) < 2:
            hosts = [h for h in syslog_hosts(self.cand)]
            for h in hosts:
                self.stage({"kind": "log_del", "server": h},
                           f"delete shared log-settings syslog {v[0]} server {h}")
            return
        self.stage({"kind": "log_del", "server": v[1]},
                   f"delete shared log-settings syslog {v[0]} server {v[1]}")

    # -- op: cli settings ---------------------------------------------------
    def set_pager(self, v, k):
        self.term_length = 24 if k[-1] == "on" else 0

    def set_term(self, v, k):
        if "height" in k:
            self.term_length = int(v[0])
        else:
            self.term_width = int(v[0])

    def show_cli_info(self, v, k):
        self.p(f"User                   : {self.user}")
        self.p(f"Current mode           : {'configure' if self.mode == 'config' else 'operational'}")
        self.p(f"Pager                  : {'enabled' if self.term_length else 'disabled'}")
        self.p(f"Terminal height        : {self.term_length}")
        self.p(f"Terminal width         : {self.term_width}")
        self.p(f"Config output format   : {self.output_format}")
        self.p(f"Firewall               : {self.host} through {self.backend.label}")

    def show_admins(self, v, k):
        self.p(f"{'Admin':<16}{'From':<22}{'Client':<8}Session-start")
        self.p("-" * 70)
        self.p(f"{self.user[:15]:<16}{'this computer':<22}{'CLI':<8}{self.started}")

    # -- op: diagnostics ----------------------------------------------------
    def _src_ip(self, src):
        if parse_ip(src):
            return src
        m = pan_model(self.live)
        iid = zone_of(m, src)
        if iid is None:
            raise CliError(f"{src} is not an address or a pfSense interface.")
        it = m["interfaces"][iid]
        ip = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
        if not parse_ip(ip or ""):
            raise CliError(f"{it['name']} has no IPv4 address.")
        return ip

    def _opts(self, v, k):
        names = [w for w in k if w in ("count", "source", "host")]
        return dict(zip(names, v))

    def ping(self, v, k):
        o = self._opts(v, k)
        host = o["host"]
        if not HOST_RE.fullmatch(host):
            raise CliError("Invalid host.")
        n = int(o.get("count", 5))
        body = {"host": host, "count": n}
        if "source" in o:
            body["source_address"] = self._src_ip(o["source"])
        self.flush()
        d = self.backend.post("diagnostics/ping", body, timeout=n * 3 + 15) or {}
        for l in (d.get("output") or "").splitlines():
            self.p(l)

    def traceroute(self, v, k):
        o = self._opts(v, k)
        host = o["host"]
        if not HOST_RE.fullmatch(host):
            raise CliError("Invalid host.")
        src = f"-s {self._src_ip(o['source'])} " if "source" in o else ""
        self.flush()
        d = self.backend.post("diagnostics/command_prompt",
                              {"command": f"traceroute -I -n -w 1 -q 3 -m 15 {src}{host}"},
                              timeout=90) or {}
        for l in (d.get("output") or "").splitlines():
            self.p(l)

    def restart(self, v, k):
        if not self.ask(f"Executing this command will disconnect the current session. "
                        f"Do you want to continue? (y or n) ", default="n"):
            return
        self.backend.post("diagnostics/reboot", {})
        core.audit(self.tool, self.backend.label, "restart")
        self.p(f"Broadcast message: The system is going down for reboot NOW ({self.host}).")
        self.running = False

    # -- op: show -----------------------------------------------------------
    def _system(self):
        try:
            return self.backend.get("status/system") or {}
        except core.ApiError:
            return {}

    def show_resources(self, v, k):
        s = self._system()
        la = s.get("cpu_load_avg") or []
        self.p(f"top - {dt.datetime.now().strftime('%H:%M:%S')} up {s.get('uptime', '?')},  "
               f"load average: {', '.join(str(x) for x in la)}")
        self.p(f"%Cpu(s): {s.get('cpu_usage', '?')} us   ({s.get('cpu_count', '?')} CPU)")
        self.p(f"Mem    : {s.get('mem_usage', '?')}% used    Swap: {s.get('swap_usage', '?')}% used")
        self.p("")
        self.show_services(v, k)

    def show_services(self, v, k):
        self.p(f"{'Service':<22}{'Enabled':<9}{'Status':<9}Description")
        for svc in self.backend.get("status/services") or []:
            self.p(f"{svc.get('name', '')[:21]:<22}{'yes' if svc.get('enabled') else 'no':<9}"
                   f"{'running' if svc.get('status') else 'stopped':<9}{svc.get('description', '')}")

    def show_env(self, v, k):
        s = self._system()
        t = s.get("temp_c")
        self.p("----------Thermal----------")
        self.p(f"  CPU temperature: {f'{t} C' if t is not None else 'no sensor reported'}")

    def show_disk(self, v, k):
        s = self._system()
        self.p(f"Filesystem   Use%")
        self.p(f"/            {s.get('disk_usage', '?')}%")

    def show_arp(self, v, k):
        want = None if not v else v[0].lower()
        rows = self.backend.get("diagnostics/arp_table") or []
        if want:
            rows = [r for r in rows if (r.get("interface") or "").lower() == want]
        self.p(f"total ARP entries in table : {len(rows)}")
        self.p("")
        self.p("status: s - static, c - complete")
        self.p("")
        self.p(f"{'interface':<16}{'ip address':<18}{'hw address':<20}{'status':<8}ttl")
        self.p("-" * 70)
        for e in rows:
            m = re.search(r"(\d+) seconds", e.get("expires") or "")
            st = "s" if e.get("permanent") else "c"
            self.p(f"{(e.get('interface') or '')[:15]:<16}{e.get('ip_address', ''):<18}"
                   f"{e.get('mac_address', ''):<20}{st:<8}{m.group(1) if m else ''}")

    def show_ntp(self, v, k):
        try:
            d = self.backend.post("diagnostics/command_prompt", {"command": "ntpq -pn"}, timeout=30)
            rows = [l for l in (d or {}).get("output", "").splitlines()
                    if l and not l.startswith(("=", "     remote"))]
        except core.ApiError:
            rows = None
        peer = next((r for r in rows or [] if r.startswith("*")), None)
        self.p(f"NTP state:")
        self.p(f"    NTP synched to {peer[1:].split()[0] if peer else 'LOCAL (not synchronized)'}")
        for t in (self.live["settings"].get("ntp") or []):
            addr = t["timeserver"]
            row = next((r for r in rows or [] if r[1:].split()[0:1] == [addr]), None)
            self.p(f"    NTP server: {addr}")
            self.p(f"        status: {'synched' if row and row.startswith('*') else 'available'}")
        if rows:
            self.p("")
            self.p("    Peers seen by ntpd:")
            for r in rows:
                self.p("      " + r)

    def _rule_names(self):
        names = {}
        labels = {}
        try:
            core.rule_counters(self.backend, labels)
        except core.ApiError:
            pass
        for t, d in labels.items():
            names[t] = "interzone-default" if d.startswith("Default deny rule") else d
        for r in self.live["rules"]:
            t = r.get("tracker")
            if not t:
                continue
            mt = TAG_RE.match(r.get("descr") or "")
            if mt:
                names[str(t)] = mt.group(1)
            elif (r.get("descr") or "").startswith(DEFAULT_TAG):
                names[str(t)] = "interzone-default"
            else:
                names[str(t)] = r.get("descr") or f"pfSense rule {t}"
        return names

    def show_log(self, v, k):
        kind = "traffic" if "traffic" in k else k[-1]
        if kind == "system":
            for e in self.backend.get("status/logs/system", {"limit": 100}) or []:
                self.p(e.get("text", ""))
            return
        filt = self._log_filter(v[0] if v else "")
        names = self._rule_names()
        ifn = {it["hwif"]: it["name"] for it in self.live["interfaces"].values()}
        rows = [x for x in reversed(core.firewall_log(self.backend, 2000))
                if self._log_match(x, filt, names)]
        self.p(f"{'Time':<16}{'Action':<8}{'From':<10}{'Proto':<7}{'Source':<23}"
               f"{'Destination':<23}Rule")
        self.p("-" * 110)
        for x in rows[:100]:
            src = f"{x['src']}:{x['sport']}" if x["sport"] else x["src"]
            dst = f"{x['dst']}:{x['dport']}" if x["dport"] else x["dst"]
            act = {"pass": "allow", "block": "deny"}.get(x["action"], x["action"])
            self.p(f"{x['time']:<16}{act:<8}{ifn.get(x['hwif'], x['hwif'])[:9]:<10}{x['proto']:<7}"
                   f"{src[:22]:<23}{dst[:22]:<23}{names.get(x['tracker'], x['tracker'])}")

    def _log_filter(self, text):
        """The PAN-OS log query fields that map onto pfSense filter log entries."""
        t = text.split()
        out = {}
        for i in range(0, len(t), 3):
            w = t[i].lower()
            op = t[i + 1] if i + 1 < len(t) else ""
            val = t[i + 2] if i + 2 < len(t) else None
            if w in ("src", "dst") and op == "in" and val:
                if not (parse_ip(val) or parse_cidr(val)):
                    raise CliError(f"{val} is not an address or network.")
                out[w] = val
            elif w in ("dport", "sport", "action", "rule") and op == "equal" and val:
                if w == "action":
                    val = {"allow": "pass", "deny": "block", "drop": "block"}.get(val.lower(), val.lower())
                out[w] = val
            else:
                raise CliError("Invalid syntax. Fields: src in IP | dst in IP | sport equal N | "
                               "dport equal N | action equal allow|deny | rule equal NAME")
        return out

    @staticmethod
    def _log_match(x, f, names=None):
        def inside(ip, spec):
            try:
                return ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(spec, strict=False)
            except ValueError:
                return False
        if "src" in f and not inside(x["src"], f["src"]):
            return False
        if "dst" in f and not inside(x["dst"], f["dst"]):
            return False
        for k in ("dport", "sport", "action"):
            if k in f and x[k] != f[k]:
                return False
        if "rule" in f and (names or {}).get(x["tracker"]) != f["rule"]:
            return False
        return True

    def clear_session_filter(self, v, k):
        t = v[0].split() if v else []
        src = dst = None
        i = 0
        while i < len(t):
            if t[i] == "source" and i + 1 < len(t):
                src, i = t[i + 1], i + 2
            elif t[i] == "destination" and i + 1 < len(t):
                dst, i = t[i + 1], i + 2
            else:
                raise CliError("Use: clear session all filter source IP [destination IP]")
        if not src and not dst:
            raise CliError("Use: clear session all filter source IP [destination IP]")
        n = core.kill_states(self.backend, src, dst)
        self.p(f"{n} sessions cleared")

    def show_sessions(self, v, k):
        ifn = {it["hwif"]: it["name"] for it in self.live["interfaces"].values()}
        rows = self.backend.get("firewall/states", {"limit": 200}) or []
        self.p(f"{'ID':<7}{'Proto':<10}{'Zone':<10}{'Dir':<5}{'Source':<24}{'Destination':<24}"
               f"{'State':<24}{'Age':<10}Bytes")
        self.p("-" * 120)
        for s in rows:
            self.p(f"{s.get('id', ''):<7}{(s.get('protocol') or '')[:9]:<10}"
                   f"{ifn.get(s.get('interface'), s.get('interface') or '')[:9]:<10}"
                   f"{(s.get('direction') or '')[:4]:<5}{(s.get('source') or '')[:23]:<24}"
                   f"{(s.get('destination') or '')[:23]:<24}{(s.get('state') or '')[:23]:<24}"
                   f"{s.get('age', ''):<10}{s.get('bytes_total', '')}")
        self.p(f"Total sessions shown: {len(rows)} (up to 200)")

    # -- objects (staged) ---------------------------------------------------
    def set_address(self, v, k):
        name, typ, val = v[0], k[-1], v[1]
        if not re.fullmatch(r"[A-Za-z0-9_]{1,31}", name):
            raise CliError(f"{name}: pfSense stores address objects as aliases, whose names allow "
                           f"only letters, digits and _ (up to 31).")
        if typ == "description":
            self.stage({"kind": "addr_set", "name": name, "description": val.strip('"')},
                       f'set address {name} description "{val.strip(chr(34))}"')
            return
        if typ == "ip-netmask":
            if not (parse_ip(val) or parse_cidr(val)):
                raise CliError("ip-netmask needs an address or network (10.1.1.1 or 10.1.0.0/16).")
        elif typ == "ip-range":
            a, _, b = val.partition("-")
            if not (parse_ip(a) and parse_ip(b)):
                raise CliError("ip-range needs A.B.C.D-A.B.C.D.")
        elif not HOST_RE.fullmatch(val):
            raise CliError("Invalid FQDN.")
        self.stage({"kind": "addr_set", "name": name, "type": typ, "value": val},
                   f"set address {name} {typ} {val}")

    def _list(self, toks):
        t = tokenize(" ".join(toks))
        if t and t[0] == "static":
            t = t[1:]
        if t and t[0] == "members":
            t = t[1:]
        if t and t[0] == "[":
            if t[-1] != "]":
                raise CliError("incomplete")
            return t[1:-1]
        return t

    def set_addr_group(self, v, k):
        name, members = v[0], self._list(v[1].split())
        if not re.fullmatch(r"[A-Za-z0-9_]{1,31}", name):
            raise CliError(f"{name}: names allow only letters, digits and _ (up to 31).")
        if not members:
            raise CliError("Give the members: set address-group NAME static [ a b ]")
        self.stage({"kind": "addrgrp_set", "name": name, "members": members},
                   f"set address-group {name} static [ {' '.join(members)} ]")

    def set_svc_group(self, v, k):
        name, members = v[0], self._list(v[1].split())
        if not re.fullmatch(r"[A-Za-z0-9_]{1,31}", name):
            raise CliError(f"{name}: names allow only letters, digits and _ (up to 31).")
        if not members:
            raise CliError("Give the members: set service-group NAME members [ a b ]")
        self.stage({"kind": "svcgrp_set", "name": name, "members": members},
                   f"set service-group {name} members [ {' '.join(members)} ]")

    def del_obj(self, kind, word):
        def f(v, k):
            self.stage({"kind": kind, "name": v[0]}, f"delete {word} {v[0]}")
        return f

    # -- NAT ----------------------------------------------------------------
    def set_nat(self, v, k):
        name, pairs = v[0], v[-1]
        attrs = [(a, val) for a, val, _ in pairs]
        text = " ".join(NatAttrs.text(a, x) for a, x in attrs)
        self.stage({"kind": "nat_set", "name": name, "attrs": attrs},
                   f"set rulebase nat rules {name} {text}".rstrip())

    def del_nat(self, v, k):
        self.stage({"kind": "nat_del", "name": v[0]}, f"delete rulebase nat rules {v[0]}")

    def move_nat(self, v, k):
        self.stage({"kind": "nat_move", "name": v[0], "where": k[-1]},
                   f"move rulebase nat rules {v[0]} {k[-1]}")

    def show_nat(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        if not m["nat"]:
            self.p("No NAT rules are managed by panos-pfsense on this firewall.")
        for i, r in enumerate(m["nat"], 1):
            self.p(f'"{r["name"]}; index: {i}" {{')
            self.p(f"        nat-type ipv4;")
            self.p(f"        from {_member(r['from'])};")
            self.p(f"        source {_member(r['source'])};")
            self.p(f"        to {r['to']};")
            self.p(f"        destination {_member(r['destination'])};")
            self.p(f"        service {r['service']};")
            if r["src_xlate"]:
                self.p(f"        translate-to \"{NatAttrs.text('source-translation', r['src_xlate'])}\";")
            if r["dst_xlate"]:
                self.p(f"        translate-to \"{NatAttrs.text('destination-translation', r['dst_xlate'])}\";")
            self.p("}")
        pf = len((self.live.get("objects") or {}).get("port_forward") or [])
        ob = len((self.live.get("objects") or {}).get("outbound_nat") or [])
        mode = ((self.live["settings"].get("natmode") or {}).get("mode"))
        self.p(f"# pfSense has {pf} port forward(s) and {ob} outbound mapping(s) in all; "
               f"outbound NAT mode is {mode}.")

    # -- DNS proxy / DHCP ---------------------------------------------------
    def set_dns_entry(self, v, k):
        proxy, entry, fqdn = v[0], v[1], v[2]
        addrs = self._list(v[3].split()) if len(v) > 3 else []
        if not addrs or not all(parse_ip(a) for a in addrs):
            raise CliError("Give the address: ... domain host.example.com address [ 10.1.1.5 ]")
        if "." not in fqdn or not HOST_RE.fullmatch(fqdn):
            raise CliError("The domain must be a full name like host.example.com.")
        self.stage({"kind": "dns_set", "proxy": proxy, "entry": entry, "domain": fqdn,
                    "address": addrs},
                   f"set network dns-proxy {proxy} static-entries {entry} domain {fqdn} "
                   f"address [ {' '.join(addrs)} ]")

    def del_dns_entry(self, v, k):
        self.stage({"kind": "dns_del", "proxy": v[0], "entry": v[1] if len(v) > 1 else None},
                   f"delete network dns-proxy {' '.join(v[:1])}"
                   + (f" static-entries {v[1]}" if len(v) > 1 else ""))

    def set_dhcp(self, v, k):
        iid = self._iface(v[0])
        line = f"set network dhcp interface {v[0]} server "
        if "ip-pool" in k:
            a, _, b = v[1].partition("-")
            if not (parse_ip(a) and parse_ip(b)):
                raise CliError("ip-pool needs a range A.B.C.D-A.B.C.D.")
            fields, line = {"range_from": a, "range_to": b}, line + f"ip-pool {v[1]}"
        elif "mode" in k:
            fields, line = {"enable": k[-1] != "disabled"}, line + f"mode {k[-1]}"
        elif "gateway" in k:
            fields, line = {"gateway": v[1]}, line + f"option gateway {v[1]}"
        elif "dns-suffix" in k:
            fields, line = {"domain": v[1]}, line + f"option dns-suffix {v[1]}"
        elif "dns" in k:
            cur = list(self.cand["dhcp"].get(iid, {}).get("dnsserver") or [])
            idx = 0 if "primary" in k else 1
            if idx < len(cur):
                cur[idx] = v[1]
            else:
                cur.append(v[1])
            fields, line = {"dnsserver": cur}, line + f"option dns {k[-1]} {v[1]}"
        elif "timeout" in k:
            fields, line = {"defaultleasetime": int(v[1]) * 60}, line + f"option lease timeout {v[1]}"
        else:
            raise CliError("incomplete")
        self.stage({"kind": "dhcp_set", "iface": iid, "fields": fields}, line)

    def set_dhcp_res(self, v, k):
        iid = self._iface(v[0])
        ip, mac = v[1], v[2].lower()
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            raise CliError("MAC address must look like 00:11:22:33:44:55.")
        self.stage({"kind": "dhcp_res", "iface": iid, "ip": ip, "mac": mac},
                   f"set network dhcp interface {v[0]} server reserved {ip} mac {mac}")

    def del_dhcp_res(self, v, k):
        self.stage({"kind": "dhcp_res", "delete": True, "ip": v[1]},
                   f"delete network dhcp interface {v[0]} server reserved {v[1]}")

    # -- config-mode helpers --------------------------------------------------
    def check_pending(self, v, k):
        self.p("yes" if self.ops or self.load_version else "no")
        if self.ops or self.load_version:
            self.show_diff(v, k)

    def save_config(self, v, k):
        path = os.path.expanduser(v[0])
        lines = render_set(config_tree(self.cand), [])
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        except OSError as e:
            raise CliError(f"Could not write {path}: {e.strerror}")
        self.p(f"Config saved to {path} (set-command format, candidate configuration)")

    def load_config(self, v, k):
        path = os.path.expanduser(v[0])
        try:
            with open(path, encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip().startswith(("set ", "delete "))]
        except OSError as e:
            raise CliError(f"Could not read {path}: {e.strerror}")
        before = len(self.ops)
        for l in lines:
            self.execute(l)
        self.p(f"Loaded {len(self.ops) - before} change(s) from {path} into the candidate "
               f"configuration. Review with 'show' and 'run show config diff'.")

    # -- more op commands ---------------------------------------------------
    def clear_session(self, v, k):
        if "all" in k:
            if not self.ask(f"Clear all sessions? This drops every connection through "
                            f"{self.host}, maybe yours too. (y or n) ", default="n"):
                return
            n = core.kill_states(self.backend)
            self.p(f"{n} sessions cleared")
            return
        rows = self.backend.get("firewall/states") or []
        st = next((x for x in rows if str(x.get("id")) == v[0]), None)
        if st is None:
            raise CliError(f"Session {v[0]} is not in the table.")
        src = (st.get("source") or "").rsplit(":", 1)[0].split("[")[0]
        dst = (st.get("destination") or "").rsplit(":", 1)[0].split("[")[0]
        n = core.kill_states(self.backend, src, dst)
        self.p(f"{n} session(s) between {src} and {dst} cleared")

    def show_session_info(self, v, k):
        d = self.backend.get("firewall/states/size") or {}
        self.p(f"Number of sessions supported:     {d.get('maximumstates', '?')}")
        self.p(f"Number of active sessions:        {d.get('currentstates', '?')}")
        mx, cur = d.get("maximumstates"), d.get("currentstates")
        if mx and cur is not None:
            self.p(f"Session table utilization:        {round(100 * cur / mx)}%")

    def show_session_id(self, v, k):
        rows = self.backend.get("firewall/states") or []
        s = next((x for x in rows if str(x.get("id")) == v[0]), None)
        if not s:
            raise CliError(f"Session {v[0]} is not in the table.")
        for key, val in s.items():
            self.p(f"        {key:<22}: {val}")

    def show_counter(self, v, k):
        d = self.backend.post("diagnostics/command_prompt", {"command": "pfctl -si"}, timeout=30) or {}
        for l in (d.get("output") or "").splitlines():
            self.p(l)

    def show_dhcp_lease(self, v, k):
        rows = self.backend.get("status/dhcp_server/leases") or []
        self.p(f"{'ip':<17}{'mac':<20}{'hostname':<20}{'state':<16}expiration")
        for r in rows:
            self.p(f"{r.get('ip', ''):<17}{r.get('mac', ''):<20}{(r.get('hostname') or '')[:19]:<20}"
                   f"{(r.get('online_status') or '')[:15]:<16}{r.get('ends', '')}")

    def show_ha(self, v, k):
        d = self.backend.get("status/carp") or {}
        self.p("Group 1:")
        self.p(f"  Mode: {'Active-Passive (CARP)' if d.get('enable') else 'not configured'}")
        self.p(f"  Local Information:")
        self.p(f"    State: {'maintenance' if d.get('maintenance_mode') else ('active' if d.get('enable') else 'standalone')}")

    def show_vpn(self, v, k):
        path = "status/ipsec/child_sas" if k[-1] in ("ipsec-sa", "flow") else "status/ipsec/sas"
        rows = self.backend.get(path) or []
        if not rows:
            self.p("No IPsec security associations.")
        for r in rows:
            self.p(", ".join(f"{a}={b}" for a, b in r.items() if not isinstance(b, (list, dict))))

    def show_log_config(self, v, k):
        for r in self.backend.get("diagnostics/config_history/revisions") or []:
            t = dt.datetime.fromtimestamp(int(r.get("time") or 0)).strftime("%Y/%m/%d %H:%M:%S")
            self.p(f"{t}  {(r.get('description') or '').strip()}")

    def show_mac(self, v, k):
        self.p(f"{'mac':<20}{'ip':<18}interface")
        for e in self.backend.get("diagnostics/arp_table") or []:
            self.p(f"{e.get('mac_address', ''):<20}{e.get('ip_address', ''):<18}{e.get('interface', '')}")

    def show_neighbor(self, v, k):
        d = self.backend.post("diagnostics/command_prompt", {"command": "ndp -an"}, timeout=30) or {}
        for l in (d.get("output") or "").splitlines():
            self.p(l)

    def netstat(self, v, k):
        cmd = "netstat -rn -f inet" if "route" in k else "netstat -an -f inet"
        d = self.backend.post("diagnostics/command_prompt", {"command": cmd}, timeout=30) or {}
        for l in (d.get("output") or "").splitlines():
            self.p(l)

    def shutdown(self, v, k):
        if not self.ask(f"Executing this command will shut down {self.host}; it needs someone "
                        f"at the hardware to start again. Continue? (y or n) ", default="n"):
            return
        self.backend.post("diagnostics/halt_system", {})
        core.audit(self.tool, self.backend.label, "shutdown")
        self.running = False

    def show_software(self, v, k):
        self.p(f"Version         Size  Released  Downloaded  Currently Installed")
        self.p(f"pfSense {self.live['version']:<10}                          yes")
        self.p("Update pfSense from System > Update in the GUI.")

    def show_opmode(self, v, k):
        self.p("normal")

    def show_routing_summary(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        conn = sum(1 for it in m["interfaces"].values() if it["enable"] and
                   (it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")))
        self.p("VIRTUAL ROUTER: default")
        self.p(f"  route table:")
        self.p(f"    total routes: {conn + len(m['routes'])}")
        self.p(f"    connected: {conn}")
        self.p(f"    static: {len(m['routes'])}")
        self.p(f"    bgp/ospf/rip: 0 (not managed here)")

    def show_dns_proxy(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        self.p(f"{'proxy':<14}{'entry':<16}{'domain':<34}address")
        for (proxy, entry), x in sorted(m["dns"].items()):
            self.p(f"{proxy[:13]:<14}{entry[:15]:<16}{x['domain'][:33]:<34}{' '.join(x['address'])}")
        other = [x for x in (self.live.get("objects") or {}).get("host_override") or []
                 if not (x.get("descr") or "").startswith("[pan-dns ")]
        if other:
            self.p(f"# {len(other)} DNS Resolver host override(s) made in the pfSense GUI are not shown.")

    def show_dhcp_cfg(self, v, k):
        m = pan_model(self.live)
        for iid, d in m["dhcp"].items():
            name = m["interfaces"].get(iid, {}).get("name", iid)
            self.p(f"interface {name}: {'enabled' if d.get('enable') else 'disabled'}, "
                   f"pool {d.get('range_from')}-{d.get('range_to')}, gateway {d.get('gateway') or 'interface address'}, "
                   f"dns {' '.join(d.get('dnsserver') or []) or 'firewall'}, lease {(d.get('defaultleasetime') or 7200) // 60} min")

    def _ip_in(self, m, ip, spec, iface=None):
        """Does address spec (pfSense rule field) cover ip?"""
        if spec in (None, "", "any"):
            return True
        neg = spec.startswith("!")
        spec = spec[1:] if neg else spec
        hit = False
        if spec == "(self)":
            hit = any(ip == (it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip"))
                      for it in m["interfaces"].values())
        else:
            base = spec[:-3] if spec.endswith(":ip") else (spec[:-2] if spec.endswith("ip") and spec[:-2] in m["interfaces"] else spec)
            if base in m["interfaces"]:
                it = m["interfaces"][base]
                a = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
                p = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
                if a and p:
                    hit = ip == a if base != spec else core.contains(ip, a, p)
            else:
                for x in addr_view(m, spec):
                    if "-" in x and all(parse_ip(y) for y in x.split("-")):
                        lo, hi = x.split("-")
                        hit = int(ipaddress.IPv4Address(lo)) <= int(ipaddress.IPv4Address(ip)) <= int(ipaddress.IPv4Address(hi))
                    else:
                        try:
                            hit = ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(x, strict=False)
                        except ValueError:
                            hit = False
                    if hit:
                        break
        return hit != neg

    def _port_in(self, m, port, spec):
        if spec in (None, "", "any"):
            return True
        vals = []
        for x in addr_view(m, spec) if spec in m["aliases"] or spec in m["svc_groups"] else [spec]:
            vals.append(x)
        if spec in m["services"]:
            vals = [m["services"][spec]["port"]]
        if spec in m["svc_groups"]:
            vals = [p for x in m["svc_groups"][spec]["members"] for _, p in svc_members(m, x) if p]
        for x in vals:
            lo, _, hi = x.replace("-", ":").partition(":")
            if lo.isdigit() and int(lo) <= port <= int(hi or lo):
                return True
        return False

    def test_policy(self, v, k):
        o = dict(zip([w for w in k if w in ("from", "to", "source", "destination", "protocol",
                                             "destination-port")], v))
        self.refresh()
        m = pan_model(self.live)
        iid = zone_of(m, o["from"])
        if iid is None:
            raise CliError(f"{o['from']} is not a zone.")
        proto = {"6": "tcp", "17": "udp", "1": "icmp"}.get(o.get("protocol", ""), o.get("protocol"))
        port = int(o["destination-port"]) if o.get("destination-port") else None
        src, dst = o["source"], o["destination"]
        names = self._rule_names()
        for r in self.live["rules"]:
            if iid not in r["interface"] or r.get("disabled") or r.get("floating"):
                continue
            rp = r.get("protocol")
            if rp not in (None, "", "any"):
                if proto is None or (rp == "tcp/udp" and proto not in ("tcp", "udp")) or \
                        (rp != "tcp/udp" and rp != proto):
                    continue
            if not self._ip_in(m, src, r.get("source")) or not self._ip_in(m, dst, r.get("destination")):
                continue
            if r.get("destination_port") and (port is None or not self._port_in(m, port, r["destination_port"])):
                continue
            name = names.get(str(r.get("tracker")), (r.get("descr") or "gui rule"))
            act = {"pass": "allow", "block": "deny", "reject": "reset-both"}.get(r.get("type"), r.get("type"))
            self.p(f'"{name}" {{')
            self.p(f"        from {o['from']};  source {src};  destination {dst};")
            self.p(f"        pfSense rule: {r.get('descr') or '(no description)'}")
            self.p(f"        action {act};")
            self.p("}")
            return
        self.p("No rule matched: pfSense blocks it by its default deny.")

    def test_fib(self, v, k):
        ip = v[0]
        self.refresh()
        m = pan_model(self.live)
        best = None
        for it in m["interfaces"].values():
            a = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
            p = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
            if it["enable"] and a and p and core.contains(ip, a, p):
                if best is None or p > best[0]:
                    best = (p, f"interface {it['name']}, directly connected")
        for r in m["routes"]:
            net = ipaddress.IPv4Network(r["network"])
            if ipaddress.IPv4Address(ip) in net and (best is None or net.prefixlen > best[0]):
                g = m["gateways"].get(r["gateway"], {})
                ifn = m["interfaces"].get(g.get("interface"), {}).get("name", "?")
                best = (net.prefixlen, f"via {r['nexthop']} interface {ifn}, static route {r['name']}")
        self.p(f"runtime route lookup: virtual-router default, destination {ip}")
        self.p(f"  {best[1] if best else 'default gateway (pfSense system default route)'}")

    def tech_support(self, v, k):
        for title, fn in (("show system info", self.show_sysinfo),
                          ("show interface all", self.show_interface),
                          ("show routing route", self.show_route),
                          ("show running security-policy", self.show_policy),
                          ("show running nat-policy", self.show_nat),
                          ("show system resources", self.show_resources),
                          ("show log system", lambda a, b: self.show_log([], ["system"]))):
            self.p("")
            self.p(f"> {title}")
            try:
                fn([], [])
            except (CliError, core.ApiError) as e:
                self.p(str(e))

    def not_here(self, reason):
        def f(v, k):
            raise CliError(f"Not available on pfSense: {reason}")
        return f

    # -- commit -------------------------------------------------------------
    def _progress(self):
        state = {"shown": 0}

        def step(done, total):
            pct = int(done * 100 / max(total, 1))
            if pct > state["shown"]:
                sys.stdout.write("." * max(1, (pct - state["shown"]) // 10) + f"{pct}%")
                sys.stdout.flush()
                state["shown"] = pct
        return step

    def _job_ids(self):
        return {e["id"]: n for n, e in enumerate(self.committer.journal(), 1)}

    def commit_cmd(self, v, k):
        comment = v[0].strip('"') if "description" in k else ""
        if self.load_version is not None:
            self._commit_version(comment)
            return
        if not self.ops:
            self.p("There are no changes to commit.")
            return
        self.refresh()
        try:
            cand = replay(pan_model(self.live), self.ops)
        except CliError as e:
            self.p(f"The firewall changed since these were staged: {e.msg}")
            self.p("Use 'revert config' and make the changes again.")
            return
        errs = validate(cand)
        if errs:
            self.p("Validation Error:")
            for e in errs:
                self.p(f" {e}")
            self.p("Commit failed")
            return
        actions = core.plan(self.live, plan_candidate(cand), self.ns_re)
        jobs = len(self.committer.journal()) + 1
        self.p(f"Commit job {jobs} is in progress. Use Ctrl+C to return to command prompt")
        self.flush()
        warnings = []
        old_zones = {i for i, lst in expand(pan_model(self.live)).items() if lst}
        for iid, lst in expand(cand).items():
            if lst and iid not in old_zones:
                gui = [r for r in self.live["rules"] if iid in r["interface"] and not tag_of(r)
                       and not r.get("floating")]
                if gui:
                    warnings.append(f"Warning: {len(gui)} pfSense GUI rule(s) on zone "
                                    f"{cand['interfaces'][iid]['name']} sit below "
                                    f"interzone-default deny and no longer match.")
        if not actions:
            sys.stdout.write("...100%\n")
            ok = True
        else:
            ok = self.committer.commit(actions, self.op_lines, comment=comment,
                                       progress=self._progress())
            sys.stdout.write("\n")
        sys.stdout.flush()
        if ok:
            self.ops, self.op_lines = [], []
            self.refresh()
            self.base = pan_model(self.live)
            self.cand = copy.deepcopy(self.base)
            for w in warnings:
                self.p(w)
            self.p("Configuration committed successfully")
        else:
            self.p("Commit failed")

    def load_config_version(self, v, k):
        entries = self.committer.journal()
        n = int(v[0])
        if not 1 <= n <= len(entries):
            raise CliError(f"Config version {n} does not exist. See 'run show jobs all'.")
        self.ops, self.op_lines = [], []
        self.cand = copy.deepcopy(self.base)
        self.load_version = (n, entries[n - 1]["id"])
        self.p(f"Config loaded from version {n}")

    def _commit_version(self, comment):
        n, mark = self.load_version
        jobs = len(self.committer.journal()) + 1
        self.p(f"Commit job {jobs} is in progress. Use Ctrl+C to return to command prompt")
        self.flush()
        step = self._progress()
        step(1, 2)
        count, ok = self.committer.rollback_since(mark, reason=f"load config version {n}")
        self.committer.commit([], [f"load config version {n}"],
                              comment=comment or f"load config version {n}")
        step(2, 2)
        sys.stdout.write("\n")
        self.load_version = None
        self.refresh()
        self.base = pan_model(self.live)
        self.cand = copy.deepcopy(self.base)
        self.p("Configuration committed successfully" if ok else
               "Commit failed: some changes could not be reverted. Check the firewall.")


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
    print("Zones are pfSense interfaces. Changes are applied by 'commit' in configure mode.")
    print()
    shell.loop()


if __name__ == "__main__":
    main()
