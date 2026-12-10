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

A learning and practice tool, not a production firewall: it imitates the vendor
command line on top of pfSense and is not a Cisco or Palo Alto product.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import getpass
import ipaddress
import json
import os
import re
import socket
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

def fw_timezone(backend):
    """The firewall's UTC offset, so times from pfSense's history match its own logs."""
    try:
        z = backend.shell('date "+%z"', 20).strip()
        sign = -1 if z.startswith("-") else 1
        return dt.timezone(sign * dt.timedelta(hours=int(z[1:3]), minutes=int(z[3:5])))
    except (core.ApiError, ValueError, IndexError):
        return None


def pan_uptime(text):
    """pfSense '3 Days 04 Hours 12 Minutes' -> PAN-OS '3 days, 4:12:00'."""
    d = {u.lower(): int(n) for n, u in re.findall(r"(\d+)\s+(Day|Hour|Minute|Second)", text or "", re.I)}
    return f"{d.get('day', 0)} days, {d.get('hour', 0)}:{d.get('minute', 0):02}:{d.get('second', 0):02}"


def pan_media(media):
    m = re.search(r"(\d+)(G|M)?base", media or "", re.I)
    mbps = "ukn"
    if m:
        mbps = int(m.group(1)) * (1000 if (m.group(2) or "").upper() == "G" else 1)
    return mbps, ("half" if "half" in (media or "") else ("full" if m else "ukn"))


PAN_APPS = {"20": "ftp", "21": "ftp", "22": "ssh", "23": "telnet", "25": "smtp", "53": "dns",
            "80": "web-browsing", "110": "pop3", "123": "ntp", "143": "imap", "161": "snmp",
            "389": "ldap", "443": "ssl", "445": "ms-ds-smb", "514": "syslog", "636": "ldap",
            "1433": "mssql-db", "3306": "mysql", "3389": "ms-rdp", "5432": "postgres",
            "5900": "vnc", "8080": "web-browsing", "8443": "ssl"}


def pan_app(proto, dport):
    proto = (proto or "").lower()
    if proto in ("icmp", "1"):
        return "ping"
    return PAN_APPS.get(str(dport or ""), "incomplete")


MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def pan_time(text):
    """'Dec 10 09:11:00' (syslog) -> '2026/12/10 09:11:00'."""
    m = re.match(r"(\w{3})\s+(\d+) (\d\d:\d\d:\d\d)", text or "")
    if not m:
        return text or ""
    now = dt.datetime.now()
    mon = MONTHS.get(m.group(1), now.month)
    year = now.year - (1 if mon > now.month else 0)
    return f"{year}/{mon:02}/{int(m.group(2)):02} {m.group(3)}"


def split_syslog(text):
    m = re.match(r"(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ ([\w./-]+?)(?:\[\d+\])?: (.*)$", text or "")
    if not m:
        return "", "", text
    return pan_time(m.group(1)), m.group(2).split("/")[-1], m.group(3)


def age_secs(text):
    try:
        parts = [int(x) for x in (text or "0").split(":")]
    except ValueError:
        return 0
    s = 0
    for p in parts:
        s = s * 60 + p
    return s


def pan_start(age):
    return (dt.datetime.now() - dt.timedelta(seconds=age_secs(age))).strftime("%a %b %d %H:%M:%S %Y")


def pan_lease(ends):
    try:
        return dt.datetime.strptime(ends, "%Y/%m/%d %H:%M:%S").strftime("%a %b %d %H:%M:%S %Y")
    except (TypeError, ValueError):
        return ends or ""


def linux_ping(text):
    """FreeBSD ping output -> the Linux iputils layout PAN-OS prints."""
    out = []
    for l in text.splitlines():
        m = re.match(r"PING (\S+) \((\S+)\): (\d+) data bytes", l)
        if m:
            out.append(f"PING {m.group(1)} ({m.group(2)}) {m.group(3)}({int(m.group(3)) + 28}) "
                       f"bytes of data.")
            continue
        m = re.match(r"(\d+ bytes from \S+) icmp_seq=(\d+) (ttl=\d+) time=([\d.]+) ms", l)
        if m:
            out.append(f"{m.group(1)} icmp_seq={int(m.group(2)) + 1} {m.group(3)} "
                       f"time={float(m.group(4)):.3f} ms")
            continue
        m = re.match(r"(\d+) packets transmitted, (\d+) packets received, ([\d.]+)% packet loss", l)
        if m:
            sent, recv = int(m.group(1)), int(m.group(2))
            out.append(f"{sent} packets transmitted, {recv} received, "
                       f"{round(float(m.group(3)))}% packet loss, time {max(sent - 1, 0) * 1000}ms")
            continue
        m = re.match(r"round-trip min/avg/max/stddev = (\S+) ms", l)
        if m:
            out.append(f"rtt min/avg/max/mdev = {m.group(1)} ms")
            continue
        out.append(l)
    return out


class PanShell(core.ShellBase):
    API_ERROR = "Server error : {}"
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
        self.p(self._fw_date("%a %b %d %H:%M:%S %Z %Y"))

    def _fw_date(self, fmt):
        try:
            return self.backend.shell(f'date "+{fmt}"', 20).strip()
        except core.ApiError:
            return dt.datetime.now().strftime(fmt.replace("%Z ", ""))

    def show_sysinfo(self, v, k):
        self.refresh()
        s = self._system()
        st = self.live["settings"]
        m = pan_model(self.live)
        mgmt = next((it for it in m["interfaces"].values() if it["name"].upper() == "LAN"),
                    next(iter(m["interfaces"].values()), None))
        ip, pfx = (None, None)
        if mgmt:
            ip = mgmt["ipaddr"] if mgmt["typev4"] == "static" else mgmt.get("live_ip")
            pfx = mgmt["subnet"] if mgmt["typev4"] == "static" else mgmt.get("live_subnet")
        gw = next((g.get("gateway") for g in self.live["gateways"].values()
                   if g.get("default") and parse_ip(g.get("gateway") or "")), None)
        plat = s.get("platform") or ""
        self.p(f"hostname: {self.host}")
        self.p(f"ip-address: {ip or 'unknown'}")
        self.p("public-ip-address: unknown")
        self.p(f"netmask: {ipaddress.IPv4Network(f'0.0.0.0/{pfx}').netmask if pfx else 'unknown'}")
        self.p(f"default-gateway: {gw or 'unknown'}")
        self.p(f"ip-assignment: {'dhcp' if mgmt and mgmt['typev4'] == 'dhcp' else 'static'}")
        self.p("ipv6-address: unknown")
        self.p(f"mac-address: {(mgmt or {}).get('mac') or 'unknown'}")
        self.p(f"time: {self._fw_date('%a %b %d %H:%M:%S %Y')}")
        self.p(f"uptime: {pan_uptime(s.get('uptime'))}")
        self.p(f"family: {'vm' if 'QEMU' in plat or 'VM' in plat else 'pfsense'}")
        self.p(f"model: {plat or 'pfSense'}")
        self.p(f"serial: {s.get('serial') or s.get('netgate_id') or 'unknown'}")
        self.p(f"sw-version: {self.live['version']}")
        self.p("app-version: 0")
        self.p("av-version: 0")
        self.p("threat-version: 0")
        self.p("wildfire-version: 0")
        self.p("url-filtering-version: 0")
        self.p(f"domain: {(st.get('hostname') or {}).get('domain') or ''}")
        self.p("multi-vsys: off")
        self.p("operational-mode: normal")

    def show_interface(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        stats = {x.get("hwif"): x for x in self.backend.get("status/interfaces") or []}
        if v and v[0] not in ("all", "hardware", "logical"):
            iid = zone_of(m, v[0])
            if iid is None:
                raise CliError(f"Interface {v[0]} does not exist.")
            return self._show_one_interface(m, iid, stats.get(m["interfaces"][iid]["hwif"], {}))
        ids = list(m["interfaces"])
        hw = []
        for iid in ids:
            h = m["interfaces"][iid]["hwif"].split(".")[0]
            if h not in [x[0] for x in hw]:
                hw.append((h, iid))
        self.p(f"total configured hardware interfaces: {len(hw)}")
        self.p("")
        self.p(f"{'name':<24}{'id':<6}{'speed/duplex/state':<30}mac address")
        self.p("-" * 80)
        for n, (h, iid) in enumerate(hw, 16):
            it = m["interfaces"][iid]
            x = stats.get(it["hwif"], {})
            mbps, duplex = pan_media(x.get("media"))
            state = "up" if it["enable"] and it["status"] == "up" else "down"
            self.p(f"{h[:23]:<24}{n:<6}{f'{mbps}/{duplex}/{state}':<30}{it['mac'] or ''}")
        self.p("")
        self.p("aggregation groups: 0")
        self.p("")
        self.p(f"total configured logical interfaces: {len(ids)}")
        self.p("")
        self.p(f"{'name':<20}{'id':<6}{'vsys':<5}{'zone':<17}{'forwarding':<25}{'tag':<7}address")
        self.p("-" * 19 + " " + "-" * 5 + " " + "-" * 4 + " " + "-" * 16 + " " + "-" * 24
               + " " + "-" * 6 + " " + "-" * 18)
        for n, iid in enumerate(ids, 16):
            it = m["interfaces"][iid]
            tag = it["hwif"].split(".")[1] if "." in it["hwif"] else "0"
            self.p(f"{it['name'][:19]:<20}{n:<6}{'1':<5}{it['name'][:16]:<17}{'vr:default':<25}"
                   f"{tag:<7}{self._addr_of(it) or 'N/A'}")

    @staticmethod
    def _addr_of(it):
        if it["typev4"] == "static" and it["ipaddr"]:
            return f"{it['ipaddr']}/{it['subnet']}"
        if it.get("live_ip"):
            return f"{it['live_ip']}/{it['live_subnet']}"
        return None

    def _show_one_interface(self, m, iid, x):
        it = m["interfaces"][iid]
        mbps, duplex = pan_media(x.get("media"))
        state = "up" if it["enable"] and it["status"] == "up" else "down"
        n = list(m["interfaces"]).index(iid) + 16
        bar = "-" * 80
        self.p(bar)
        self.p(f"Name: {it['name']}, ID: {n}")
        self.p("Link status:")
        self.p(f"  Runtime link speed/duplex/state: {mbps}/{duplex}/{state}")
        self.p("  Configured link speed/duplex/state: auto/auto/auto")
        self.p("MAC address:")
        self.p(f"  Port MAC address {it['mac'] or 'unknown'}")
        self.p("Operation mode: layer3")
        self.p(bar)
        self.p(f"Name: {it['name']}, ID: {n}")
        self.p("Operation mode: layer3")
        self.p("Virtual router default")
        self.p(f"Interface MTU {x.get('mtu') or 1500}")
        self.p(f"Interface IP address: {self._addr_of(it) or 'N/A'}")
        self.p(f"Interface IP address (dynamic): {'yes' if it['typev4'] == 'dhcp' else 'no'}")
        self.p("Interface management profile: N/A")
        self.p(f"Zone: {it['name']}, virtual system: vsys1")
        self.p("Adjust TCP MSS: no")
        self.p(bar)
        self.p("Hardware interface counters read from CPU:")
        self.p(bar)
        for name, val in (("bytes received", x.get("inbytes", 0)),
                          ("bytes transmitted", x.get("outbytes", 0)),
                          ("packets received", x.get("inpkts", 0)),
                          ("packets transmitted", x.get("outpkts", 0)),
                          ("receive errors", x.get("inerrs", 0)),
                          ("transmit errors", x.get("outerrs", 0)),
                          ("collisions", x.get("collisions", 0))):
            self.p(f"{name:<30}{val}")
        self.p(bar)

    def show_route(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        self.p("flags: A:active, ?:loose, C:connect, H:host, S:static, ~:internal, R:rip, O:ospf, B:bgp,")
        self.p("       Oi:ospf intra-area, Oo:ospf inter-area, O1:ospf ext-type-1, O2:ospf ext-type-2, "
               "E:ecmp, M:multicast")
        self.p("")
        self.p("")
        self.p("VIRTUAL ROUTER: default (id 1)")
        self.p("  ==========")
        self.p(f"{'destination':<44}{'nexthop':<40}{'metric':<7}{'flags':<11}{'age':<6}"
               f"{'interface':<19}next-AS")
        rows = self._route_rows(m)
        for net, nh, metric, flags, ifn in rows:
            self.p(f"{str(net):<44}{nh:<40}{metric:<7}{flags:<11}{'':<6}{ifn:<19}")
        self.p("total routes shown: " + str(len(rows)))

    def _route_rows(self, m):
        rows = []
        for gw in self.live["gateways"].values():
            if gw.get("default") and parse_ip(gw.get("gateway") or ""):
                ifn = m["interfaces"].get(gw.get("interface"), {}).get("name", "")
                rows.append((ipaddress.IPv4Network("0.0.0.0/0"), gw["gateway"], "10", "A S", ifn))
                break
        for it in m["interfaces"].values():
            ip = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
            pfx = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
            if ip and pfx and it["enable"]:
                net = ipaddress.IPv4Network(f"{ip}/{pfx}", strict=False)
                rows.append((net, ip, "0", "A C", it["name"]))
                rows.append((ipaddress.IPv4Network(f"{ip}/32"), "0.0.0.0", "0", "A H", ""))
        for r in m["routes"]:
            g = m["gateways"].get(r["gateway"], {})
            ifn = m["interfaces"].get(g.get("interface"), {}).get("name", "")
            rows.append((ipaddress.IPv4Network(r["network"]), str(r["nexthop"]), "10", "A S", ifn))
        return sorted(rows, key=lambda x: (int(x[0].network_address), x[0].prefixlen))

    def show_policy(self, v, k):
        self.refresh()
        for i, (name, body) in enumerate(self._policy_list(), 1):
            self._print_rule(name, i, body)

    def _print_rule(self, name, idx, body):
        self.p(f'"{name}; index: {idx}" {{')
        for key, val in body:
            self.p(f"        {key} {val};" if key != "icmp-unreachable:" else f"        {key} {val}")
        self.p("}")
        self.p("")

    def _policy_list(self):
        """Every rule pf evaluates, as PAN-OS shows them: this CLI's rules, then the ones
        made in the pfSense GUI (named after their description), then interzone-default."""
        m = pan_model(self.live)
        out = []
        for r in m["rules"]:
            if r["disabled"]:
                continue
            out.append((r["name"], self._rule_body(
                _member(r["from"]), _member(r["source"]), _member(r["to"]),
                _member(r["destination"]), f"0:{_member(r['application'])}/{_member(r['service'])}",
                r["action"])))
        names = self._rule_names()
        # pf puts this CLI's deny under its own rules on a zone, so GUI rules on such a
        # zone come after interzone-default and never match: list them after it
        shut = {i for r in self.live["rules"] if (r.get("descr") or "").startswith(DEFAULT_TAG)
                for i in r["interface"]}
        later = []
        for r in self.live["rules"]:
            if tag_of(r) or r.get("disabled") or r.get("floating"):
                continue
            zones = [self.live["interfaces"].get(i, {}).get("name", i) for i in r["interface"]]
            dest = later if set(r["interface"]) & shut else out
            proto = r.get("protocol") or "any"
            port = r.get("destination_port") or "any"
            act = {"pass": "allow", "block": "drop", "reject": "reset-both"}.get(r.get("type"), "allow")
            nm = names.get(str(r.get("tracker"))) or r.get("descr") or f"rule-{r.get('tracker')}"
            v6 = r.get("ipprotocol") == "inet6"
            dest.append((nm, self._rule_body(
                _member(zones), self._pan_addr(r.get("source"), v6), "any",
                self._pan_addr(r.get("destination"), v6), f"0:any/{proto}/any/{port}", act)))
        out.append(("interzone-default", self._rule_body("any", "any", "any", "any",
                                                         "0:any/any/any/any", "deny")))
        return out + later

    @staticmethod
    def _rule_body(frm, src, to, dst, appsvc, action):
        return [("from", frm), ("source", src), ("source-region", "none"), ("to", to),
                ("destination", dst), ("destination-region", "none"), ("user", "any"),
                ("category", "any"), ("application/service", appsvc), ("action", action),
                ("icmp-unreachable:", "no"), ("terminal", "yes")]

    def _pan_addr(self, x, v6=False):
        """A pfSense rule address as PAN-OS shows it: a network, an address or an object."""
        if x in (None, "", "any"):
            return "any"
        neg = x.startswith("!")
        x = x[1:] if neg else x
        ifs = self.live["interfaces"]
        out = x
        base = x[:-3] if x.endswith(":ip") else (x[:-2] if x.endswith("ip") and x[:-2] in ifs else None)
        if v6 and (x in ifs or base in ifs):
            out = ifs[x if x in ifs else base]["name"] + ("-net" if x in ifs else "-address")
        elif x in ifs:
            it = ifs[x]
            a = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
            p = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
            out = str(ipaddress.IPv4Network(f"{a}/{p}", strict=False)) if a and p else it["name"]
        elif base in ifs:
            it = ifs[base]
            out = (it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")) or it["name"]
        elif x == "(self)":
            out = "any"
        return f"!{out}" if neg else out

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
        self.p(f"{'Enqueued':<22}{'Dequeued':<11}{'ID':>6}  {'PositionInQ':<42}{'Type':<14}"
               f"{'Status':<7}{'Result':<7}Completed")
        self.p("-" * 120)
        for n, e in reversed(list(enumerate(entries, 1))):
            t = e["time"][:19].replace("-", "/").replace("T", " ")
            res = "FAIL" if e["state"] == "rollback-failed" else "OK"
            self.p(f"{t:<22}{t[11:]:<11}{n:>6}  {'':<42}{'Commit':<14}{'FIN':<7}{res:<7}{t[11:]}")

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
        self.p(f"Process ID              : {os.getpid()}")
        self.p(f"Pager                   : {'enabled' if self.term_length else 'disabled'}")
        self.p("Vsys configuration mode : disabled")
        self.p(f"Config output format    : {self.output_format}")
        self.p("Scripting mode          : off")

    def show_admins(self, v, k):
        self.p(f"{'Admin':<17}{'From':<16}{'Client':<7}{'Session-start':<22}Idle-for")
        self.p("-" * 80)
        start = self.started[5:]
        self.p(f"{self.user[:16]:<17}{socket.gethostname()[:15]:<16}{'CLI':<7}{start:<22}00:00:00s")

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
        for l in linux_ping(d.get("output") or ""):
            self.p(l)

    def traceroute(self, v, k):
        o = self._opts(v, k)
        host = o["host"]
        if not HOST_RE.fullmatch(host):
            raise CliError("Invalid host.")
        src = f"-s {self._src_ip(o['source'])} " if "source" in o else ""
        self.flush()
        d = self.backend.post("diagnostics/command_prompt",
                              {"command": f"traceroute -I -n -w 1 -q 3 -m 30 {src}{host}"},
                              timeout=120) or {}
        for l in (d.get("output") or "").splitlines():
            if l.startswith("traceroute to"):
                l = re.sub(r"\d+ hops max, \d+ byte packets", "30 hops max, 60 byte packets", l)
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
        la = list(s.get("cpu_load_avg") or []) + [0, 0, 0]
        cpu = float(s.get("cpu_usage") or 0)
        try:
            total = int(self.backend.shell("sysctl -n hw.physmem", 20).strip()) / 1048576
        except (core.ApiError, ValueError):
            total = 0.0
        used = total * float(s.get("mem_usage") or 0) / 100
        ps = self._ps()
        self.p(f"top - {self._fw_date('%H:%M:%S')} up {pan_uptime(s.get('uptime'))},  1 user,  "
               f"load average: {float(la[0]):.2f}, {float(la[1]):.2f}, {float(la[2]):.2f}")
        self.p(f"Tasks: {len(ps):>3} total,   1 running, {max(len(ps) - 1, 0):>3} sleeping,   "
               f"0 stopped,   0 zombie")
        self.p(f"%Cpu(s): {cpu:4.1f} us,  0.0 sy,  0.0 ni, {100 - cpu:4.1f} id,  0.0 wa,  0.0 hi,  "
               f"0.0 si,  0.0 st")
        self.p(f"MiB Mem : {total:8.1f} total, {total - used:8.1f} free, {used:8.1f} used, "
               f"{0:8.1f} buff/cache")
        self.p(f"MiB Swap: {0:8.1f} total, {0:8.1f} free, {0:8.1f} used. {total - used:8.1f} avail Mem")
        self.p("")
        self.p(f"{'PID':>7} {'USER':<9}{'PR':>3}{'NI':>4}{'VIRT':>9}{'RES':>8}{'SHR':>7} S  %CPU  %MEM"
               f"     TIME+ COMMAND")
        for p in ps[:20]:
            mem = 100 * p["rss"] / 1048576 / total if total else 0
            self.p(f"{p['pid']:>7} {p['user'][:8]:<9}{20:>3}{0:>4}{p['vsz']:>9}{p['rss'] // 1024:>8}"
                   f"{0:>7} {'R' if p['cpu'] else 'S'} {p['cpu']:5.1f} {mem:5.1f} {p['time']:>9} "
                   f"{p['comm']}")

    def _ps(self):
        try:
            out = self.backend.shell("ps -axo pid,user,vsz,rss,pcpu,time,comm", 30)
        except core.ApiError:
            return []
        rows = []
        for l in out.splitlines()[1:]:
            f = l.split(None, 6)
            if len(f) < 7 or not f[0].isdigit():
                continue
            try:
                rows.append({"pid": int(f[0]), "user": f[1], "vsz": int(f[2]),
                             "rss": int(f[3]) * 1024, "cpu": float(f[4]), "time": f[5],
                             "comm": f[6]})
            except ValueError:
                continue
        return sorted(rows, key=lambda r: -r["cpu"])

    def show_services(self, v, k):
        svcs = {x.get("name"): x for x in self.backend.get("status/services") or []}

        def on(name):
            x = svcs.get(name)
            return "Enabled" if x and x.get("enabled") and x.get("status") else "Disabled"
        self.p("HTTP              : Disabled")
        self.p("HTTPS             : Enabled")
        self.p("Telnet            : Disabled")
        self.p(f"SSH               : {on('sshd')}")
        self.p("Ping              : Enabled")
        self.p(f"SNMP              : {on('bsnmpd')}")

    def show_env(self, v, k):
        s = self._system()
        t = s.get("temp_c")
        self.p("-" * 31 + "Thermal" + "-" * 31)
        self.p(f"{'Slot':<6}{'Description':<31}{'Alarm':<7}{'Degrees C':>9}  {'Min C':>5}  {'Max C':>5}")
        self.p(f"{'----':<6}{'-' * 29:<31}{'-----':<7}{'-' * 9}  {'-' * 5}  {'-' * 5}")
        if t is not None:
            self.p(f"{'1':>4}  {'Temperature @ CPU':<31}{'False':<7}{float(t):>9.1f}  {5.0:>5.1f}  "
                   f"{85.0:>5.1f}")

    def show_disk(self, v, k):
        self.p(f"{'Filesystem':<16}{'Size':>5}{'Used':>6}{'Avail':>6}{'Use%':>5} Mounted on")
        try:
            out = self.backend.shell("df -h", 30)
        except core.ApiError:
            s = self._system()
            self.p(f"{'/dev/root':<16}{'-':>5}{'-':>6}{'-':>6}{str(s.get('disk_usage', '?')) + '%':>5} /")
            return
        for l in out.splitlines()[1:]:
            f = l.split()
            if len(f) >= 6 and not f[0].startswith(("devfs", "fdescfs", "procfs")):
                self.p(f"{f[0][:15]:<16}{f[1]:>5}{f[2]:>6}{f[3]:>6}{f[4]:>5} {' '.join(f[5:])}")

    def show_arp(self, v, k):
        want = None if not v else v[0].lower()
        rows = self.backend.get("diagnostics/arp_table") or []
        names = self._ifnames()
        for r in rows:
            r["_if"] = names.get(r.get("interface"), r.get("interface") or "")
        if want and want != "all":
            rows = [r for r in rows if r["_if"].lower() == want]
        self.p(f"{'maximum of entries supported :':<36}2500")
        self.p(f"{'default timeout:':<36}1200 seconds")
        self.p(f"{'total ARP entries in table :':<36}{len(rows)}")
        self.p(f"{'total ARP entries shown :':<36}{len(rows)}")
        self.p("status: s - static, c - complete, e - expiring, i - incomplete")
        self.p("")
        self.p(f"{'interface':<18}{'ip address':<16}{'hw address':<18}{'port':<19}{'status':<9}ttl")
        self.p("-" * 80)
        for e in rows:
            m = re.search(r"(\d+) seconds", e.get("expires") or "")
            st = "s" if e.get("permanent") else "c"
            port = self._hwif_of(e.get("interface"))
            self.p(f"{e['_if'][:17]:<18}{e.get('ip_address', ''):<16}{e.get('mac_address', ''):<18}"
                   f"{port[:18]:<19}{st:<9}{m.group(1) if m else ''}")

    def _ifnames(self):
        out = {}
        for iid, it in self.live["interfaces"].items():
            out[it["hwif"]] = it["name"]
            out[it["name"]] = it["name"]
            out[iid] = it["name"]
        return out

    def _hwif_of(self, x):
        for iid, it in self.live["interfaces"].items():
            if x in (iid, it["name"], it["hwif"]):
                return it["hwif"]
        return x or ""

    def show_ntp(self, v, k):
        try:
            d = self.backend.post("diagnostics/command_prompt", {"command": "ntpq -pn"}, timeout=30)
            rows = [l for l in (d or {}).get("output", "").splitlines()
                    if l and not l.startswith(("=", "     remote"))]
        except core.ApiError:
            rows = []
        peer = next((r for r in rows if r.startswith("*")), None)
        self.p("NTP state:")
        self.p(f"    NTP synched to {peer[1:].split()[0] if peer else 'LOCAL'}")
        for t in (self.live["settings"].get("ntp") or []):
            addr = t["timeserver"]
            row = next((r for r in rows if r[1:].split()[0:1] == [addr]), None)
            f = row[1:].split() if row else []
            reach = f[6] if len(f) > 6 else "0"
            self.p(f"    NTP server: {addr}")
            self.p(f"        status: {'synched' if row and row.startswith('*') else 'available'}")
            self.p("        authentication-type: none")
            self.p(f"        reachable: {'no' if reach == '0' else 'yes'}")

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
        bar = "=" * 79
        if kind == "system":
            self.p(f"{'Time':<20}{'Severity':<14}{'Subtype':<8} {'Object':<16} {'EventID':<20} "
                   f"{'ID':<2} Description")
            self.p(bar)
            for e in reversed(self.backend.get("status/logs/system", {"limit": 100}) or []):
                t, proc, msg = split_syslog(e.get("text", ""))
                sub = "auth" if proc in ("sshd", "sshd-session", "php-fpm", "login", "sudo") else "general"
                sev = "informational"
                lv = re.match(r"(EMERG|ALERT|CRIT|ERROR|WARNING|NOTICE|INFO|DEBUG):?\s+", msg)
                if lv:
                    sev = {"EMERG": "critical", "ALERT": "critical", "CRIT": "critical",
                           "ERROR": "high", "WARNING": "medium"}.get(lv.group(1), sev)
                    msg = msg[lv.end():]
                elif re.search(r"(?i)authentication failure|failed password|invalid user", msg):
                    sev = "medium"
                self.p(f"{t:<20}{sev:<14}{sub:<8} {'':<16} {sub:<20} {'0':<2} {proc}: {msg}")
            return
        filt = self._log_filter(v[0] if v else "")
        names = self._rule_names()
        ifn = {it["hwif"]: it["name"] for it in self.live["interfaces"].values()}
        rows = [x for x in reversed(core.firewall_log(self.backend, 2000))
                if self._log_match(x, filt, names)]
        self.p(f"{'Time':<20}{'App':<16}{'From':<16}{'Src Port':<10}Source")
        self.p(f"{'Rule':<20}{'Action':<16}{'To':<16}{'Dst Port':<10}Destination")
        self.p(f"{'':<20}{'Src User':<16}{'Dst User':<26}End Reason")
        self.p(bar)
        for x in rows[:100]:
            deny = x["action"] != "pass"
            act = "deny" if deny else "allow"
            app = "not-applicable" if deny else pan_app(x["proto"], x["dport"])
            frm = ifn.get(x["hwif"], x["hwif"])
            to = self._zone_for_ip(x["dst"]) or frm
            rule = str(names.get(x["tracker"], x["tracker"]))
            self.p(f"{pan_time(x['time']):<20}{app[:15]:<16}{frm[:15]:<16}{x['sport'] or '0':<10}"
                   f"{x['src']}")
            self.p(f"{rule[:19]:<20}{act:<16}{to[:15]:<16}{x['dport'] or '0':<10}{x['dst']}")
            self.p(f"{'':<20}{'':<16}{'':<26}{'policy-deny' if deny else 'n/a'}")
            self.p("")

    def _zone_for_ip(self, ip):
        """The zone (pfSense interface) whose network holds ip, or the default-route zone."""
        best = None
        for it in self.live["interfaces"].values():
            a = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
            p = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
            try:
                if a and p and core.contains(ip, a, p) and (best is None or int(p) > best[0]):
                    best = (int(p), it["name"])
            except (ValueError, TypeError):
                continue
        if best:
            return best[1]
        for r in self.live["routes"]:
            try:
                if ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(r["network"]):
                    g = self.live["gateways"].get(r["gateway"], {})
                    return self.live["interfaces"].get(g.get("interface"), {}).get("name")
            except ValueError:
                continue
        for g in self.live["gateways"].values():
            if g.get("default"):
                return self.live["interfaces"].get(g.get("interface"), {}).get("name")
        wan = self.live["interfaces"].get("wan")
        return wan["name"] if wan else None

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
                raise CliError("Invalid syntax.")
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
                raise CliError("Invalid syntax.")
        if not src and not dst:
            raise CliError("Invalid syntax.")
        n = core.kill_states(self.backend, src, dst)
        self.p(f"Number of sessions that match filter: {n}")

    def show_sessions(self, v, k):
        rows = self.backend.get("firewall/states", {"limit": 200}) or []
        bar = "-" * 80
        self.p(bar)
        self.p(f"{'ID':<13}{'Application':<15}{'State':<8}{'Type':<5}{'Flag':<6}"
               f"Src[Sport]/Zone/Proto (translated IP[Port])")
        self.p(f"{'Vsys':<47}Dst[Dport]/Zone (translated IP[Port])")
        self.p(bar)
        for s in rows:
            f = self._flow(s)
            self.p(f"{s.get('id', ''):<13}{f['app'][:14]:<15}{'ACTIVE':<8}{'FLOW':<5}{'':<6}"
                   f"{f['src']}[{f['sport']}]/{f['szone']}/{f['proto']}  "
                   f"({f['src']}[{f['sport']}])")
            self.p(f"{'vsys1':<47}{f['dst']}[{f['dport']}]/{f['dzone']}  "
                   f"({f['dst']}[{f['dport']}])")

    def _flow(self, s):
        def split(x):
            x = (x or "").split(" ")[0]
            m6 = re.fullmatch(r"(.+)\[(\d+)\]", x)        # IPv6: addr[port]
            if m6:
                return m6.group(1), m6.group(2)
            a, _, p = x.rpartition(":")
            return (a, p) if a and p.isdigit() and a.count(":") == 0 else (x, "0")
        src, sport = split(s.get("source"))
        dst, dport = split(s.get("destination"))
        proto = (s.get("protocol") or "").lower()
        names = self._ifnames()
        szone = names.get(s.get("interface"), s.get("interface") or "")
        if (s.get("direction") or "") == "out":
            szone = self._zone_for_ip(src) or szone
        return {"src": src, "sport": sport, "dst": dst, "dport": dport,
                "proto": {"tcp": "6", "udp": "17", "icmp": "1"}.get(proto, proto),
                "app": pan_app(proto, dport), "szone": szone,
                "dzone": self._zone_for_ip(dst) or szone}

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
        i = 0
        for r in m["nat"]:
            i += 1
            body = [("nat-type", "ipv4"), ("from", _member(r["from"])),
                    ("source", _member(r["source"])), ("to", r["to"]), ("to-interface", " "),
                    ("destination", _member(r["destination"])), ("service", f"0:{r['service']}")]
            if r["src_xlate"]:
                body.append(("translate-to",
                             f'"src: {NatAttrs.text("source-translation", r["src_xlate"])}"'))
            if r["dst_xlate"]:
                body.append(("translate-to",
                             f'"dst: {NatAttrs.text("destination-translation", r["dst_xlate"])}"'))
            body.append(("terminal", "no"))
            self._print_nat(r["name"], i, body)
        for r in (self.live.get("objects") or {}).get("port_forward") or []:
            if (r.get("descr") or "").startswith("[pan-"):
                continue
            i += 1
            zone = self.live["interfaces"].get(r.get("interface") or "", {}).get("name") \
                or r.get("interface") or "any"
            port = r.get("destination_port") or "any"
            body = [("nat-type", "ipv4"), ("from", "any"), ("source", self._pan_addr(r.get("source"))),
                    ("to", zone), ("to-interface", " "),
                    ("destination", self._pan_addr(r.get("destination"))),
                    ("service", f"0:{r.get('protocol') or 'any'}/any/{port}"),
                    ("translate-to", f'"dst: {r.get("target")}' +
                     (f':{r.get("local_port")}' if r.get("local_port") else "") + '"'),
                    ("terminal", "no")]
            self._print_nat(r.get("descr") or f"port-forward-{i}", i, body)

    def _print_nat(self, name, idx, body):
        self.p(f'"{name}; index: {idx}" {{')
        for key, val in body:
            self.p(f"        {key} {val};")
        self.p("}")
        self.p("")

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
            if not self.ask("Clear all sessions? (y or n) ", default="n"):
                return
            core.kill_states(self.backend)
            return
        rows = self.backend.get("firewall/states") or []
        st = next((x for x in rows if str(x.get("id")) == v[0]), None)
        if st is None:
            raise CliError(f"Session {v[0]} is not valid")
        f = self._flow(st)
        core.kill_states(self.backend, f["src"], f["dst"])
        self.p(f"session {v[0]} cleared")

    def show_session_info(self, v, k):
        d = self.backend.get("firewall/states/size") or {}
        rows = self.backend.get("firewall/states", {"limit": 5000}) or []
        by = {}
        for s in rows:
            p = (s.get("protocol") or "").lower()
            by[p] = by.get(p, 0) + 1
        mx, cur = d.get("maximumstates"), d.get("currentstates", len(rows))
        bar = "-" * 80

        def row(a, b):
            self.p(f"{a:<49}{b}")
        row("target-dp:", "*.dp0")
        self.p(bar)
        row("Number of sessions supported:", mx or "unknown")
        row("Number of allocated sessions:", cur)
        row("Number of active TCP sessions:", by.get("tcp", 0))
        row("Number of active UDP sessions:", by.get("udp", 0))
        row("Number of active ICMP sessions:", by.get("icmp", 0))
        row("Number of active GTPc sessions:", 0)
        row("Number of active GTPu sessions:", 0)
        row("Number of pending GTPu sessions:", 0)
        row("Number of active BCAST sessions:", 0)
        row("Number of active MCAST sessions:", 0)
        row("Number of active predict sessions:", 0)
        row("Number of active SCTP sessions:", by.get("sctp", 0))
        row("Number of active SCTP associations:", 0)
        row("Session table utilization:", f"{round(100 * cur / mx) if mx else 0}%")
        self.p(bar)

    def show_session_id(self, v, k):
        rows = self.backend.get("firewall/states") or []
        s = next((x for x in rows if str(x.get("id")) == v[0]), None)
        if not s:
            raise CliError(f"Session {v[0]} is not valid")
        f = self._flow(s)
        self.p("")
        self.p(f"Session {v[0]:>14}")
        for title, a, b, ap, bp, z in (("c2s flow", f["src"], f["dst"], f["sport"], f["dport"], f["szone"]),
                                       ("s2c flow", f["dst"], f["src"], f["dport"], f["sport"], f["dzone"])):
            self.p("")
            self.p(f"        {title}:")
            self.p(f"                source:      {a} [{z}]")
            self.p(f"                dst:         {b}")
            self.p(f"                proto:       {f['proto']}")
            self.p(f"                sport:       {ap:<16}dport:      {bp}")
            self.p(f"                state:       {'ACTIVE':<16}type:       FLOW")
            self.p("                src user:    unknown")
            self.p("                dst user:    unknown")
        self.p("")
        hw = self._hwif_of(s.get("interface"))
        out_if = next((it["hwif"] for it in self.live["interfaces"].values()
                       if it["name"] == f["dzone"]), hw)
        for a, b in (("start time", pan_start(s.get("age"))),
                     ("timeout", f"{age_secs(s.get('age')) + age_secs(s.get('expires_in'))} sec"),
                     ("time to live", f"{age_secs(s.get('expires_in'))} sec"),
                     ("total byte count(c2s)", s.get("bytes_out", s.get("bytes_total", 0))),
                     ("total byte count(s2c)", s.get("bytes_in", 0)),
                     ("layer7 packet count(c2s)", s.get("packets_out", 0)),
                     ("layer7 packet count(s2c)", s.get("packets_in", 0)),
                     ("vsys", "vsys1"), ("application", f["app"]),
                     ("session to be logged at end", "True"),
                     ("session in session ager", "True"),
                     ("session updated by HA peer", "False"),
                     ("layer7 processing", "enabled"),
                     ("URL filtering enabled", "False"),
                     ("session via syn-cookies", "False"),
                     ("session terminated on host", "False"),
                     ("session traverses tunnel", "False"),
                     ("captive portal session", "False"),
                     ("ingress interface", hw), ("egress interface", out_if),
                     ("session QoS rule", "N/A (class 4)"),
                     ("end-reason", "unknown")):
            self.p(f"        {a:<37}: {b}")

    def show_counter(self, v, k):
        d = self.backend.post("diagnostics/command_prompt", {"command": "pfctl -si"}, timeout=30) or {}
        pf = {}
        for l in (d.get("output") or "").splitlines():
            m = re.match(r"\s+([a-z][a-z -]+?)\s{2,}(\d+)", l)
            if m:
                pf[m.group(1).strip()] = int(m.group(2))
        denied = 0
        try:
            labels = {}
            counts = core.rule_counters(self.backend, labels)
            block = {str(r.get("tracker")) for r in self.live["rules"] if r.get("type") != "pass"}
            block |= {t for t, lb in labels.items() if lb.lower().startswith(("default deny", "block "))}
            denied = sum(n for t, n in counts.items() if t in block)
        except core.ApiError:
            pass
        rows = [("pkt_recv", pf.get("searches", 0), "info", "packet", "pktproc", "Packets received"),
                ("session_allocated", pf.get("inserts", 0), "info", "session", "resource",
                 "Sessions allocated"),
                ("session_freed", pf.get("removals", 0), "info", "session", "resource", "Sessions freed"),
                ("session_installed", pf.get("current entries", 0), "info", "session", "resource",
                 "Sessions installed"),
                ("flow_policy_deny", denied, "drop", "flow", "session",
                 "Session setup: denied by policy"),
                ("flow_ipfrag_recv", pf.get("fragment", 0), "info", "flow", "ipfrag",
                 "IP fragments received"),
                ("flow_rcv_err", pf.get("short", 0) + pf.get("bad-offset", 0), "drop", "flow", "parse",
                 "Packets dropped: flow stage receive error"),
                ("flow_tcp_non_syn_drop", pf.get("state-mismatch", 0), "drop", "flow", "session",
                 "Packets dropped: non-SYN TCP without session match"),
                ("flow_session_setup_limit", pf.get("state-limit", 0) + pf.get("src-limit", 0), "drop",
                 "flow", "session", "Session setup: limit reached"),
                ("flow_l4_cksm_err", pf.get("proto-cksum", 0), "drop", "flow", "parse",
                 "Packets dropped: TCP/UDP checksum error"),
                ("flow_alloc_fail", pf.get("memory", 0), "drop", "flow", "resource",
                 "Session setup: failed to allocate memory")]
        rows = [r for r in rows if r[1]]
        self.p("")
        self.p("Global counters:")
        self.p("Elapsed time since last sampling: 0.000 seconds")
        self.p("")
        self.p(f"{'name':<38}{'value':>10}{'rate':>9} {'severity':<9} {'category':<9} {'aspect':<9} "
               f"description")
        self.p("-" * 80)
        for name, val, sev, cat, asp, desc in rows:
            self.p(f"{name:<38}{val:>10}{0:>9} {sev:<9} {cat:<9} {asp:<9} {desc}")
        self.p(f"Total counters shown: {len(rows)}")
        self.p("-" * 80)

    def show_dhcp_lease(self, v, k):
        rows = self.backend.get("status/dhcp_server/leases") or []
        m = pan_model(self.live)
        groups = {}
        for r in rows:
            name = self._zone_for_ip(r.get("ip") or "") or "unknown"
            groups.setdefault(name, []).append(r)
        for name, lst in groups.items():
            self.p(f'interface: "{name}"')
            d = m["dhcp"].get(zone_of(m, name)) or {}
            try:
                size = (int(ipaddress.IPv4Address(d["range_to"]))
                        - int(ipaddress.IPv4Address(d["range_from"])) + 1)
                self.p(f"Allocated IPs: {len(lst)}, Total number of IPs in pool: {size}. "
                       f"{100 * len(lst) / size:.4f}% used")
            except (KeyError, ValueError, TypeError):
                pass
            self.p(f"  {'ip':<18}{'mac':<20}{'hostname':<22}lease")
            for r in lst:
                self.p(f"  {r.get('ip', ''):<18}{r.get('mac', ''):<20}{(r.get('hostname') or '')[:21]:<22}"
                       f"{pan_lease(r.get('ends'))}")

    def show_ha(self, v, k):
        d = self.backend.get("status/carp") or {}
        if not d.get("enable"):
            self.p("HA not enabled")
            return
        self.p("Group 1:")
        self.p("  Mode: Active-Passive")
        self.p("  Local Information:")
        self.p("    Version: 1")
        self.p(f"    State: {'suspended' if d.get('maintenance_mode') else 'active'}")

    def show_vpn(self, v, k):
        child = k[-1] in ("ipsec-sa", "flow")
        rows = self.backend.get("status/ipsec/child_sas" if child else "status/ipsec/sas") or []
        if not rows:
            if child:
                self.p("No IPSec SA found.")
            else:
                self.p("There is no IKEv1 phase-1 SA found.")
                self.p("")
                self.p("There is no IKEv2 SA found.")
            return
        if child:
            self.p(f"{'GwID/client IP':<16}{'TnID':<6}{'Peer-Address':<22}{'Tunnel(Gateway)':<30}"
                   f"{'Algorithm':<22}{'SPI(in)':<10}{'SPI(out)':<10}life(Sec/KB)")
            self.p("-" * 130)
            for i, r in enumerate(rows, 1):
                self.p(f"{i:<16}{i:<6}{str(r.get('remote-host') or r.get('remote_host') or ''):<22}"
                       f"{str(r.get('name') or r.get('con_id') or ''):<30}"
                       f"{str(r.get('encr-alg') or ''):<22}{str(r.get('spi-in') or ''):<10}"
                       f"{str(r.get('spi-out') or ''):<10}{r.get('life-time', '')}")
            return
        self.p("IKEv2 SAs")
        self.p(f"{'Gateway ID':<16}{'Peer-Address':<23}{'Gateway Name':<23}{'Role':<5}{'SN':<9}"
               f"{'Algorithm':<22}{'Established':<16}{'Expiration':<16}ST")
        self.p(f"{'----------':<16}{'------------':<23}{'------------':<23}{'----':<5}{'--':<9}"
               f"{'---------':<22}{'-----------':<16}{'----------':<16}--")
        for i, r in enumerate(rows, 1):
            self.p(f"{i:<16}{str(r.get('remote-host') or r.get('remote_host') or ''):<23}"
                   f"{str(r.get('con_id') or r.get('name') or ''):<23}"
                   f"{'Init' if r.get('initiator') else 'Resp':<5}{i:<9}"
                   f"{str(r.get('encr-alg') or ''):<22}{str(r.get('established') or ''):<16}"
                   f"{str(r.get('rekey-time') or ''):<16}{str(r.get('state') or '')[:12]}")

    def show_log_config(self, v, k):
        self.p(f"{'Time':<20}{'Administrator':<14}{'Host':<16}{'Command':<9}{'Result':<11}Path")
        self.p("=" * 79)
        revs = self.backend.get("diagnostics/config_history/revisions") or []
        tz = fw_timezone(self.backend)
        for r in sorted(revs, key=lambda r: -int(r.get("time") or 0)):
            t = dt.datetime.fromtimestamp(int(r.get("time") or 0), tz).strftime("%Y/%m/%d %H:%M:%S")
            d = (r.get("description") or "").strip()
            who, _, what = d.partition(": ")
            user, _, host = who.partition("@")
            if not what:
                user, host, what = "admin", "", d
            host = re.sub(r"\s*\(.*\)$", "", host)
            self.p(f"{t:<20}{user[:13]:<14}{host[:15]:<16}{'edit':<9}{'Succeeded':<11}{what.strip()}")

    def show_mac(self, v, k):
        rows = self.backend.get("diagnostics/arp_table") or []
        names = self._ifnames()
        self.p(f"{'maximum of entries supported :':<36}2048")
        self.p(f"{'default timeout:':<36}1800 seconds")
        self.p(f"{'total MAC entries in table :':<36}{len(rows)}")
        self.p(f"{'total MAC entries shown :':<36}{len(rows)}")
        self.p("status: s - static, c - complete, i - incomplete")
        self.p("")
        self.p(f"{'vlan':<20}{'hw address':<20}{'interface':<20}{'status':<8}ttl")
        self.p("-" * 80)
        for e in rows:
            m = re.search(r"(\d+) seconds", e.get("expires") or "")
            hw = self._hwif_of(e.get("interface"))
            vlan = hw.split(".")[1] if "." in hw else "untagged"
            self.p(f"{names.get(e.get('interface'), '')[:8] + '/' + vlan:<20}"
                   f"{e.get('mac_address', ''):<20}{hw[:19]:<20}"
                   f"{'s' if e.get('permanent') else 'c':<8}{m.group(1) if m else ''}")

    def show_neighbor(self, v, k):
        d = self.backend.post("diagnostics/command_prompt", {"command": "ndp -an"}, timeout=30) or {}
        rows = []
        for l in (d.get("output") or "").splitlines()[1:]:
            f = l.split()
            if len(f) >= 4:
                rows.append(f)
        names = self._ifnames()
        self.p(f"{'total ND entries in table :':<36}{len(rows)}")
        self.p(f"{'total ND entries shown :':<36}{len(rows)}")
        self.p("status: s - static, c - complete, e - expiring, i - incomplete")
        self.p("")
        self.p(f"{'interface':<18}{'ip address':<38}{'hw address':<18}{'status':<9}ttl")
        self.p("-" * 90)
        for f in rows:
            ttl = re.sub(r"\D", "", f[3]) if f[3] != "permanent" else ""
            st = "s" if f[3] == "permanent" else ("i" if f[1] == "(incomplete)" else "c")
            self.p(f"{names.get(f[2], f[2])[:17]:<18}{f[0].split('%')[0][:37]:<38}{f[1][:17]:<18}"
                   f"{st:<9}{ttl}")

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
        self.p(f"{'Version':<16}{'Size':>6}  {'Released':<12}{'Downloaded':<12}Currently Installed")
        self.p("-" * 80)
        self.p(f"{self.live['version']:<16}{'':>6}  {'':<12}{'yes':<12}yes")

    def show_opmode(self, v, k):
        self.p("normal")

    def show_routing_summary(self, v, k):
        self.refresh()
        rows = self._route_rows(pan_model(self.live))
        by = {}
        for r in rows:
            by[r[3]] = by.get(r[3], 0) + 1
        self.p("VIRTUAL ROUTER: default (id 1)")
        self.p("  ==========")
        self.p("  Route Table:")
        self.p(f"    All Routes:                {len(rows)}")
        self.p(f"    Active Routes:             {len(rows)}")
        self.p("  Route Table (by protocol):")
        self.p(f"    connect:                   {by.get('A C', 0)}")
        self.p(f"    host:                      {by.get('A H', 0)}")
        self.p(f"    static:                    {by.get('A S', 0)}")
        for proto in ("rip", "ospf", "ospfv3", "bgp"):
            self.p(f"    {proto + ':':<27}0")

    def show_dns_proxy(self, v, k):
        self.refresh()
        m = pan_model(self.live)
        rows = [(proxy, entry, x["domain"], x["address"]) for (proxy, entry), x in sorted(m["dns"].items())]
        for x in (self.live.get("objects") or {}).get("host_override") or []:
            if (x.get("descr") or "").startswith("[pan-dns "):
                continue
            ips = x.get("ip") or []
            rows.append(("default", x.get("host") or "",
                         ".".join(y for y in (x.get("host"), x.get("domain")) if y),
                         ips if isinstance(ips, list) else [ips]))
        self.p(f"{'Proxy':<14}{'Entry':<16}{'Domain':<34}Address")
        self.p("-" * 80)
        for proxy, entry, dom, addrs in rows:
            self.p(f"{proxy[:13]:<14}{entry[:15]:<16}{dom[:33]:<34}{' '.join(addrs)}")

    def show_dhcp_cfg(self, v, k):
        m = pan_model(self.live)
        self.p(f"{'Interface':<34}{'GW':<17}{'DNS1':<17}{'DNS2':<17}{'DNS-Suffix':<17}Inherit source")
        self.p("-" * 113)
        dom = (self.live["settings"].get("hostname") or {}).get("domain") or ""
        for iid, d in m["dhcp"].items():
            if not d.get("enable"):
                continue
            it = m["interfaces"].get(iid, {})
            own = it.get("ipaddr") or "0.0.0.0"
            dns = list(d.get("dnsserver") or [])
            self.p(f"{it.get('name', iid):<34}{d.get('gateway') or own:<17}{(dns or [own])[0]:<17}"
                   f"{dns[1] if len(dns) > 1 else '0.0.0.0':<17}{dom:<17}")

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
            raise CliError(f"{o['from']} is not a valid zone")
        proto = {"6": "tcp", "17": "udp", "1": "icmp"}.get(o.get("protocol", ""), o.get("protocol"))
        port = int(o["destination-port"]) if o.get("destination-port") else None
        src, dst = o["source"], o["destination"]
        policy = self._policy_list()
        names = self._rule_names()
        name = "interzone-default"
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
            mt = TAG_RE.match(r.get("descr") or "")
            name = mt.group(1) if mt else (names.get(str(r.get("tracker"))) or r.get("descr")
                                           or f"rule-{r.get('tracker')}")
            break
        for i, (n, body) in enumerate(policy, 1):
            if n == name:
                self._print_rule(n, i, body)
                return
        self._print_rule(name, len(policy), self._rule_body("any", "any", "any", "any",
                                                            "0:any/any/any/any", "deny"))

    def test_fib(self, v, k):
        ip = v[0]
        self.refresh()
        m = pan_model(self.live)
        best = None
        for it in m["interfaces"].values():
            a = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
            p = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
            if it["enable"] and a and p and core.contains(ip, a, p):
                if best is None or int(p) > best[0]:
                    best = (int(p), it["name"], a, None, "0")
        for r in m["routes"]:
            net = ipaddress.IPv4Network(r["network"])
            if ipaddress.IPv4Address(ip) in net and (best is None or net.prefixlen > best[0]):
                g = m["gateways"].get(r["gateway"], {})
                it = m["interfaces"].get(g.get("interface"), {})
                best = (net.prefixlen, it.get("name", "?"), it.get("ipaddr") or it.get("live_ip"),
                        str(r["nexthop"]), "10")
        if best is None:
            for g in self.live["gateways"].values():
                if g.get("default") and parse_ip(g.get("gateway") or ""):
                    it = m["interfaces"].get(g.get("interface"), {})
                    best = (0, it.get("name", "?"), it.get("ipaddr") or it.get("live_ip"),
                            g["gateway"], "10")
        bar = "-" * 80
        self.p(bar)
        self.p("runtime route lookup")
        self.p(bar)
        self.p("virtual-router:   default")
        self.p(f"destination:      {ip}")
        if best is None:
            self.p("result:           no route")
        else:
            self.p("result:")
            self.p(f"     interface   {best[1]}")
            self.p(f"     source      {best[2] or 'N/A'}")
            if best[3]:
                self.p(f"     via         {best[3]}")
            self.p(f"     metric      {best[4]}")
        self.p(bar)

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
                names = self._rule_names() if gui else {}
                for r in gui:
                    nm = names.get(str(r.get("tracker"))) or r.get("descr") or f"rule-{r.get('tracker')}"
                    warnings.append(f"Warning: vsys1: Security Policy: Rule 'interzone-default' "
                                    f"shadows rule '{nm}'.")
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
    p = argparse.ArgumentParser(description="Palo Alto PAN-OS-style command line for pfSense.",
                                epilog="A learning and practice tool, not a production firewall. "
                                       "Not a Palo Alto Networks product.")
    core.add_common_args(p)
    args = p.parse_args(argv)
    backend = core.connect(args, "panos-pfsense")
    try:
        shell = PanShell(backend)
    except core.ApiError as e:
        raise SystemExit(f"Could not read the firewall: {e}")
    core.audit(shell.tool, backend.label, "login")
    path = os.path.join(core.STATE_DIR, "panos-last-login.json")
    try:
        with open(path, encoding="utf-8") as f:
            seen = json.load(f)
    except (OSError, ValueError):
        seen = {}
    if seen.get(backend.label):
        print(f"Last login: {seen[backend.label]}")
        print()
    print("Number of failed attempts since last successful login: 0")
    print()
    print()
    seen[backend.label] = (dt.datetime.now().strftime("%a %b %d %H:%M:%S %Y")
                           + f" from {socket.gethostname()}")
    try:
        os.makedirs(core.STATE_DIR, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(seen, f)
    except OSError:
        pass
    shell.loop()


if __name__ == "__main__":
    main()
