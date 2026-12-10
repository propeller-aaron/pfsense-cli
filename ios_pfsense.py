#!/usr/bin/env python3
"""
ios_pfsense.py - a Packet Tracer-style Cisco IOS command line for pfSense.

    python ios_pfsense.py --host 192.168.10.1 --insecure
    python ios_pfsense.py --mock            (built-in lab firewall, no network)

As on a Cisco router, each configuration line takes effect when you enter it.
Use `configure terminal revert timer <minutes>` and `configure confirm` as the
safety net, and `write memory` / `configure replace nvram:startup-config` to
save and return to a known configuration. See README.md.

A learning and practice tool, not a production firewall: it imitates the vendor
command line on top of pfSense and is not a Cisco or Palo Alto product.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import ipaddress
import json
import os
import re
import sys
import threading

import pfsense_core as core
from pfsense_core import (CliError, arg, ask, custom, kw, parse_ip, prefix_to_mask,
                          prefix_to_wildcard, tag_of, wildcard_to_prefix, mask_to_prefix)

VERSION = "0.1.0"
TAG_RE = re.compile(r"^\[(ext|std)-acl (\S+) (\d+|deny-all)\]\s?(.*)$")
OTHER_TAG_RE = re.compile(r"^\[(pan|pan-default) ")

PORTS = {"bgp": 179, "bootpc": 68, "bootps": 67, "domain": 53, "ftp": 21,
         "ftp-data": 20, "isakmp": 500, "ldap": 389, "ntp": 123, "pop3": 110,
         "smtp": 25, "snmp": 161, "ssh": 22, "syslog": 514, "telnet": 23,
         "tftp": 69, "www": 80, "https": 443}
PORT_NAME = {80: "www", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 21: "ftp",
             20: "ftp-data", 69: "tftp", 110: "pop3", 123: "ntp", 161: "snmp",
             179: "bgp", 389: "ldap", 500: "isakmp", 514: "syslog", 67: "bootps",
             68: "bootpc", 443: "443"}


# --------------------------------------------------------------------------
# ACL entries
# --------------------------------------------------------------------------

HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,252})")
PREFS_FILE = os.path.join(core.STATE_DIR, "ios-prefs.json")
DEFAULT_ALIASES = {"h": "help", "lo": "logout", "p": "ping", "s": "show", "w": "where"}
WORD_RE = re.compile(r"^\s*(\S+)")


class _Need(Exception):
    def __init__(self, options):
        super().__init__("need")
        self.options = options


class _Toks:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self, options):
        if self.i >= len(self.t):
            raise _Need(options)
        self.i += 1
        return self.t[self.i - 1]


def _kw(tok, words, pos):
    try:
        w = core.match_keyword(tok, words)
    except CliError:
        raise CliError("ambiguous", pos)
    return w


GUI_ACL_PREFIX = "pfSense_"   # read-only lists that show the rules made in the pfSense GUI


def cisco_mac(mac):
    h = (mac or "").replace(":", "").replace("-", "").lower()
    return ".".join(h[i:i + 4] for i in range(0, 12, 4)) if len(h) == 12 else mac


def media_speed(media):
    """'1000baseT <full-duplex>' -> (1000, 'full')."""
    m = re.search(r"(\d+)(G|M)?base", media or "", re.I)
    mbps = 1000
    if m:
        mbps = int(m.group(1)) * (1000 if (m.group(2) or "").upper() == "G" else 1)
    return mbps, ("half" if "half" in (media or "") else "full")


def ios_uptime(text):
    """pfSense '3 Days 04 Hours 12 Minutes' -> IOS '3 days, 4 hours, 12 minutes'."""
    parts = re.findall(r"(\d+)\s+(Day|Hour|Minute|Second)", text or "", re.I)
    out = [f"{int(n)} {u.lower()}{'s' if int(n) != 1 else ''}" for n, u in parts
           if u.lower() != "second"]
    return ", ".join(out) or "0 minutes"


MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def syslog_key(text):
    m = re.match(r"(\w{3})\s+(\d+) (\d\d:\d\d:\d\d)", text or "")
    return (MONTHS.get(m.group(1), 0), int(m.group(2)), m.group(3)) if m else (0, 0, "")


def ios_syslog_line(text):
    """'Dec 10 09:00:01 fw sshd[100]: Accepted ...' -> 'Dec 10 09:00:01: %SYS-6-SSHD: Accepted ...'."""
    m = re.match(r"(\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ ([\w./-]+?)(?:\[\d+\])?: (.*)$", text or "")
    if not m:
        return text
    proc = re.sub(r"[^A-Z0-9]", "_", m.group(2).split("/")[-1].upper())
    msg = m.group(3)
    sev = 6
    lv = re.match(r"(EMERG|ALERT|CRIT|ERROR|WARNING|NOTICE|INFO|DEBUG):?\s+", msg)
    if lv:
        sev = {"EMERG": 0, "ALERT": 1, "CRIT": 2, "ERROR": 3, "WARNING": 4, "NOTICE": 5,
               "INFO": 6, "DEBUG": 7}[lv.group(1)]
        msg = msg[lv.end():]
    return f"{m.group(1)}: %SYS-{sev}-{proc}: {msg}"


def sis_state(st):
    s = (st.get("state") or "").upper()
    if "ESTABLISHED" in s or s.startswith(("MULTIPLE", "0:0")):
        return "SIS_OPEN"
    if "SYN" in s or s.startswith("SINGLE") or "NO_TRAFFIC" in s:
        return "SIS_OPENING"
    return "SIS_CLOSING"


def inspect_proto(st):
    p = (st.get("protocol") or "").lower()
    dport = (st.get("destination") or "").rsplit(":", 1)[-1]
    names = {"22": "ssh", "23": "telnet", "25": "smtp", "53": "dns", "80": "http",
             "110": "pop3", "443": "https", "445": "cifs", "3389": "rdp"}
    if p in ("tcp", "udp"):
        return names.get(dport, p)
    return p or "ip"


def ios_route_lines(routes):
    """IOS 'show ip route' body: classful headers, then routes with their codes."""
    out = []
    groups = {}
    for net, code, text in routes:
        if net.prefixlen == 0:
            out.append(f"{code:<6}{net} {text}")
            continue
        first = int(net.network_address) >> 24
        cls = 8 if first < 128 else (16 if first < 192 else 24)
        major = ipaddress.IPv4Network((int(net.network_address) >> (32 - cls) << (32 - cls), cls))
        groups.setdefault(major, []).append((net, code, text))
    for major in sorted(groups, key=lambda n: int(n.network_address)):
        items = sorted(groups[major], key=lambda r: (int(r[0].network_address), r[0].prefixlen))
        masks = {n.prefixlen for n, _, _ in items}
        if len(items) == 1 and items[0][0] == major:
            n, code, text = items[0]
            out.append(f"{code:<6}{n} {text}")
            continue
        if len(masks) == 1:
            out.append(f"      {major} is subnetted, {len(items)} subnet{'s' if len(items) != 1 else ''}")
        else:
            out.append(f"      {major} is variably subnetted, {len(items)} subnets, {len(masks)} masks")
        for n, code, text in items:
            out.append(f"{code:<9}{n} {text}")
    return out


class AclSpec:
    """Parses the part of an ACL entry after permit/deny."""

    def __init__(self, standard, aliases):
        self.standard = standard
        self.aliases = aliases  # callable -> dict of pfSense aliases

    def _addr(self, s, kind, std=False):
        opts = [("A.B.C.D", f"{kind.capitalize()} address"),
                ("any", f"Any {kind} host"),
                ("host", f"A single {kind} host")]
        if not std:
            opts.append(("object-group", f"{kind.capitalize()} network object group (pfSense alias)"))
        tok = s.take(opts)
        pos = s.i - 1
        ip = parse_ip(tok)
        if ip:
            if std:
                nxt = s.peek()
                if nxt is not None and parse_ip(nxt):
                    s.i += 1
                    wc = nxt
                else:
                    return f"{ip}/32", True
            else:
                wc = s.take([("A.B.C.D", f"{kind.capitalize()} wildcard bits")])
                if not parse_ip(wc):
                    raise CliError("invalid", s.i - 1)
            try:
                pfx = wildcard_to_prefix(wc)
            except ValueError:
                raise CliError("% pfSense needs a contiguous wildcard (like 0.0.0.255).", s.i - 1)
            net = ipaddress.IPv4Network(f"{ip}/{pfx}", strict=False)
            return str(net), False
        w = _kw(tok, [o[0] for o in opts if o[0] != "A.B.C.D"], pos)
        if w == "any":
            return "any", False
        if w == "host":
            h = s.take([("A.B.C.D", f"{kind.capitalize()} address")])
            if not parse_ip(h):
                raise CliError("invalid", s.i - 1)
            return f"{parse_ip(h)}/32", False
        if w == "object-group":
            name = s.take([("WORD", "Object group name (pfSense alias)")])
            al = self.aliases()
            match = next((n for n in al if n.lower() == name.lower()), None)
            if match is None:
                raise CliError(f"% Object group {name} does not exist. Create it as a "
                               f"pfSense alias first.", s.i - 1)
            return "og:" + match, False
        raise CliError("invalid", pos)

    PORT_OPS = [("eq", "Match only packets on a given port number"),
                ("gt", "Match only packets with a greater port number"),
                ("lt", "Match only packets with a lower port number"),
                ("range", "Match only packets in the range of port numbers")]

    @staticmethod
    def _port(s):
        opts = [("<0-65535>", "Port number")] + sorted(
            (n, f"({v})") for n, v in PORTS.items())
        tok = s.take(opts)
        if tok.isdigit() and 0 < int(tok) <= 65535:
            return int(tok)
        w = core.match_keyword(tok, PORTS) if tok else None
        if w is None:
            raise CliError("invalid", s.i - 1)
        return PORTS[w]

    def _portop(self, s):
        nxt = s.peek()
        if nxt is None:
            return None
        try:
            w = core.match_keyword(nxt, [o for o, _ in self.PORT_OPS])
        except CliError:
            return None
        if w is None:
            return None
        s.i += 1
        a = self._port(s)
        if w == "eq":
            return str(a)
        if w == "gt":
            if a >= 65535:
                raise CliError("invalid", s.i - 1)
            return f"{a + 1}:65535"
        if w == "lt":
            if a <= 1:
                raise CliError("invalid", s.i - 1)
            return f"1:{a - 1}"
        b = self._port(s)
        if b < a:
            raise CliError("invalid", s.i - 1)
        return str(a) if a == b else f"{a}:{b}"

    def _walk(self, toks):
        s = _Toks(toks)
        e = {"protocol": "ip", "src": "any", "sport": None, "dst": "any",
             "dport": None, "log": False}
        end = []
        if self.standard:
            e["src"], open_wc = self._addr(s, "source", std=True)
            if open_wc and s.peek() is None:
                end.append(("A.B.C.D", "Source wildcard bits"))
        else:
            popts = [("icmp", "Internet Control Message Protocol"),
                     ("ip", "Any Internet Protocol"),
                     ("tcp", "Transmission Control Protocol"),
                     ("udp", "User Datagram Protocol")]
            tok = s.take(popts)
            p = _kw(tok, [o for o, _ in popts], s.i - 1)
            if p is None:
                raise CliError("invalid", s.i - 1)
            e["protocol"] = p
            ported = p in ("tcp", "udp")
            e["src"], _ = self._addr(s, "source")
            if ported:
                e["sport"] = self._portop(s)
            if s.peek() is None:
                dst_opts = [("A.B.C.D", "Destination address"), ("any", "Any destination host"),
                            ("host", "A single destination host"),
                            ("object-group", "Destination network object group (pfSense alias)")]
                raise _Need((self.PORT_OPS if ported and e["sport"] is None else []) + dst_opts)
            e["dst"], _ = self._addr(s, "destination")
            if ported:
                e["dport"] = self._portop(s)
                if e["dport"] is None and s.peek() is None:
                    end.extend(self.PORT_OPS)
        nxt = s.peek()
        if nxt is not None:
            if _kw(nxt, ["log"], s.i) == "log":
                e["log"] = True
                s.i += 1
            else:
                raise CliError("invalid", s.i)
        else:
            end.append(("log", "Log matches against this entry"))
        if s.peek() is not None:
            raise CliError("invalid", s.i)
        end.append(("<cr>", ""))
        return e, end

    def options(self, toks, partial):
        try:
            _, opts = self._walk(toks)
        except _Need as n:
            opts = n.options
        except CliError:
            return []
        if partial is None:
            return opts
        return [(w, h) for w, h in opts
                if w[0].isalpha() and not w.isupper() and w.startswith(partial.lower())]

    def parse(self, toks, base):
        try:
            e, _ = self._walk(toks)
        except _Need:
            raise CliError("incomplete")
        except CliError as err:
            if err.pos is not None:
                err.pos += base
            raise
        return e


def entry_to_rule(e, action, tag, remark):
    def pf_addr(a):
        if a == "any":
            return "any"
        if a.startswith("og:"):
            return a[3:]
        if a.endswith("/32"):
            return a[:-3]
        return a
    ported = e["protocol"] in ("tcp", "udp")
    return {
        "type": "pass" if action == "permit" else "block",
        "protocol": None if e["protocol"] == "ip" else e["protocol"],
        "source": pf_addr(e["src"]),
        "source_port": e["sport"] if ported else None,
        "destination": pf_addr(e["dst"]),
        "destination_port": e["dport"] if ported else None,
        "log": e["log"],
        "descr": f"{tag} {remark}".strip(),
    }


def rule_to_entry(r):
    def addr(a):
        if a in (None, "", "any"):
            return "any"
        if parse_ip(a):
            return a + "/32"
        if core.parse_cidr(a):
            return core.parse_cidr(a)
        return "og:" + a
    proto = r.get("protocol") or "ip"
    if proto == "any":
        proto = "ip"
    return ("permit" if r.get("type") == "pass" else "deny"), {
        "protocol": proto, "src": addr(r.get("source")), "sport": r.get("source_port") or None,
        "dst": addr(r.get("destination")), "dport": r.get("destination_port") or None,
        "log": bool(r.get("log"))}


def fmt_addr(a):
    if a == "any":
        return "any"
    if a.startswith("og:"):
        return "object-group " + a[3:]
    net = ipaddress.IPv4Network(a)
    if net.prefixlen == 32:
        return f"host {net.network_address}"
    return f"{net.network_address} {net.hostmask}"


def fmt_port(p):
    if not p:
        return ""
    if ":" in str(p):
        a, b = (int(x) for x in str(p).split(":"))
        if b == 65535 and a > 1:
            return f" gt {PORT_NAME.get(a - 1, a - 1)}"
        if a == 1:
            return f" lt {PORT_NAME.get(b + 1, b + 1)}"
        return f" range {PORT_NAME.get(a, a)} {PORT_NAME.get(b, b)}"
    return f" eq {PORT_NAME.get(int(p), p)}"


def fmt_entry(action, e, standard):
    if standard:
        a = e["src"]
        if a.endswith("/32"):
            txt = a[:-3]
        elif a == "any":
            txt = "any"
        else:
            txt = fmt_addr(a)
        return f"{action} {txt}" + (" log" if e["log"] else "")
    return (f"{action} {e['protocol']} {fmt_addr(e['src'])}{fmt_port(e['sport'])} "
            f"{fmt_addr(e['dst'])}{fmt_port(e['dport'])}" + (" log" if e["log"] else ""))


# --------------------------------------------------------------------------
# Model: live pfSense -> IOS view, and staged operations on it
# --------------------------------------------------------------------------

def ios_model(live):
    m = {"interfaces": copy.deepcopy(live["interfaces"]),
         "gateways": copy.deepcopy(live["gateways"]),
         "routes": copy.deepcopy(live["routes"]),
         "aliases": live["aliases"],
         "acls": {}, "acl_type": {}, "bindings": {}, "remarks": {},
         "settings": copy.deepcopy(live.get("settings") or {}),
         "foreign": set()}
    for r in live["rules"]:
        t = tag_of(r)
        if not t:
            continue
        if OTHER_TAG_RE.match(t):
            for i in r["interface"]:
                m["foreign"].add(i)
            continue
        mt = TAG_RE.match(r.get("descr") or "")
        if not mt:
            continue
        kind, name, seq, remark = mt.groups()
        m["acl_type"][name] = "standard" if kind == "std" else "extended"
        acl = m["acls"].setdefault(name, {})
        for i in r["interface"]:
            m["bindings"][i] = name
        if seq != "deny-all":
            action, e = rule_to_entry(r)
            acl.setdefault(int(seq), {"action": action, "entry": e, "remark": remark})
    return m


def acl_kind_for(name):
    if name.isdigit():
        n = int(name)
        return "standard" if n < 100 or 1300 <= n <= 1999 else "extended"
    return None


def find_iface(m, name):
    low = name.lower()
    for iid, it in m["interfaces"].items():
        if low in (str(iid).lower(), it["name"].lower(), it["hwif"].lower()):
            return iid
    raise CliError(f"% Invalid interface {name}. Use 'show ip interface brief' to list them.")


def resolve_gateway(m, nexthop, create):
    ip = parse_ip(nexthop)
    if ip:
        for g in m["gateways"].values():
            if g["gateway"] == ip:
                return g["name"]
        if not create:
            return None
        for iid, it in m["interfaces"].items():
            pip = it["ipaddr"] if it["typev4"] == "static" else it.get("live_ip")
            pfx = it["subnet"] if it["typev4"] == "static" else it.get("live_subnet")
            if pip and pfx and core.contains(ip, pip, pfx):
                name = "GW_" + ip.replace(".", "_")
                m["gateways"][name] = {"name": name, "interface": iid, "gateway": ip,
                                       "descr": "added by ios-pfsense"}
                return name
        raise CliError(f"% Next hop {ip} is not on a connected network.")
    for g in m["gateways"]:
        if g.lower() == nexthop.lower():
            return g
    raise CliError(f"% {nexthop} is not an address or a pfSense gateway name.")


def apply_op(m, op):
    k = op["kind"]
    if k == "route_add":
        gw = resolve_gateway(m, op["nexthop"], create=True)
        for r in m["routes"]:
            if r["network"] == op["network"] and r["gateway"] == gw:
                if op.get("descr"):
                    r["descr"] = op["descr"]
                return
        m["routes"].append({"network": op["network"], "gateway": gw,
                            "descr": op.get("descr") or "", "disabled": False})
    elif k == "route_del":
        gw = resolve_gateway(m, op["nexthop"], create=False) if op.get("nexthop") else None
        hit = [r for r in m["routes"] if r["network"] == op["network"]
               and (op.get("nexthop") is None or r["gateway"] == gw)]
        if not hit:
            raise CliError("%No matching route to delete")
        m["routes"] = [r for r in m["routes"] if r not in hit]
    elif k == "if_enable":
        m["interfaces"][op["iface"]]["enable"] = op["value"]
    elif k == "if_addr":
        it = m["interfaces"][op["iface"]]
        if it["typev4"] != "static":
            raise CliError(f"% {it['name']} gets its address by {it['typev4']} in pfSense. "
                           f"Change the address type in the pfSense GUI.")
        it["ipaddr"], it["subnet"] = op["ip"], op["prefix"]
    elif k in ("acl_new", "acl_add", "acl_remark"):
        name, typ = op["name"], op["type"]
        have = m["acl_type"].get(name)
        if have and have != typ:
            raise CliError(f"% {name} is a {have} access list.")
        m["acl_type"][name] = typ
        acl = m["acls"].setdefault(name, {})
        if k == "acl_remark":
            m["remarks"][name] = op["text"]
        elif k == "acl_add":
            for ent in acl.values():
                if ent["action"] == op["action"] and ent["entry"] == op["entry"]:
                    return  # IOS ignores a duplicate entry
            seq = op.get("seq")
            if seq is None:
                seq = (max(acl) + 10) if acl else 10
            elif seq in acl:
                raise CliError("% Duplicate sequence number")
            acl[seq] = {"action": op["action"], "entry": op["entry"],
                        "remark": m["remarks"].pop(name, "")}
    elif k == "acl_del_seq":
        acl = m["acls"].get(op["name"], {})
        if op["seq"] not in acl:
            raise CliError(f"% Sequence {op['seq']} is not in {op['name']}.")
        del acl[op["seq"]]
    elif k == "acl_del_entry":
        acl = m["acls"].get(op["name"], {})
        for seq, ent in list(acl.items()):
            if ent["action"] == op["action"] and ent["entry"] == op["entry"]:
                del acl[seq]
    elif k == "acl_del":
        m["acls"].pop(op["name"], None)
        m["acl_type"].pop(op["name"], None)
        for iid, n in list(m["bindings"].items()):
            if n == op["name"]:
                del m["bindings"][iid]
    elif k == "bind":
        name = op["name"]
        if name not in m["acls"]:
            raise CliError(f"% Access list {name} does not exist. Create it first.")
        if not m["acls"][name]:
            raise CliError(f"% Access list {name} has no entries yet.")
        if op["iface"] in m["foreign"]:
            raise CliError(f"% Rules on {m['interfaces'][op['iface']]['name']} are managed by "
                           f"panos_pfsense. Remove those first.")
        m["bindings"][op["iface"]] = name
    elif k == "unbind":
        if m["bindings"].get(op["iface"]) != op["name"]:
            raise CliError(f"% {op['name']} is not applied to "
                           f"{m['interfaces'][op['iface']]['name']}.")
        del m["bindings"][op["iface"]]
    elif k in ("set", "ns_add", "ns_del", "ntp_add", "ntp_del", "log_add", "log_del"):
        apply_setting(m, op)
    else:
        raise CliError(f"% Internal error: unknown op {k}")


def _need_setting(m, key, what):
    st = m["settings"].get(key)
    if st is None:
        raise CliError(f"% This firewall's REST API does not offer {what}.")
    return st


def apply_setting(m, op):
    k = op["kind"]
    if k == "set":
        _need_setting(m, op["key"], op["key"])[op["field"]] = op["value"]
    elif k in ("ns_add", "ns_del"):
        st = _need_setting(m, "dns", "DNS server settings")
        cur = list(st.get("dnsserver") or [])
        if k == "ns_add":
            for x in op["servers"]:
                if x not in cur:
                    cur.append(x)
            if len(cur) > 4:
                raise CliError("% pfSense holds up to 4 DNS servers in this list.")
        else:
            cur = [x for x in cur if op["servers"] and x not in op["servers"]]
        st["dnsserver"] = cur
    elif k in ("ntp_add", "ntp_del"):
        if m["settings"].get("ntp") is None:
            raise CliError("% This firewall's REST API does not offer NTP settings.")
        lst = [t for t in m["settings"]["ntp"] if t["timeserver"] != op["server"]]
        if k == "ntp_add":
            lst.append({"timeserver": op["server"],
                        "type": "pool" if "pool" in op["server"] else "server",
                        "prefer": bool(op.get("prefer")), "noselect": False})
        elif len(lst) == len(m["settings"]["ntp"]):
            raise CliError(f"% {op['server']} is not an NTP server here.")
        m["settings"]["ntp"] = lst
    else:
        st = _need_setting(m, "logs", "syslog settings")
        slots = ("remoteserver", "remoteserver2", "remoteserver3")
        hosts = [st.get(x) for x in slots if st.get(x)]
        if k == "log_add":
            if op["server"] not in hosts:
                if len(hosts) >= 3:
                    raise CliError("% pfSense sends to at most 3 remote syslog servers.")
                hosts.append(op["server"])
        else:
            if op["server"] not in hosts:
                raise CliError(f"% {op['server']} is not a logging host here.")
            hosts.remove(op["server"])
        for i, x in enumerate(slots):
            st[x] = hosts[i] if i < len(hosts) else None
        st["enableremotelogging"] = bool(hosts)
        if hosts:
            st["logall"] = True


def replay(base, ops):
    m = copy.deepcopy(base)
    for op in ops:
        apply_op(m, op)
    return m


def acl_tags(name, typ):
    pre = "ext" if typ == "extended" else "std"
    return pre, f"[{pre}-acl {name} deny-all]"


def plan_candidate(m):
    managed = {}
    for iid in m["interfaces"]:
        name = m["bindings"].get(iid)
        desired = []
        if name and m["acls"].get(name):
            typ = m["acl_type"].get(name, "extended")
            pre, deny_tag = acl_tags(name, typ)
            for seq in sorted(m["acls"][name]):
                ent = m["acls"][name][seq]
                tag = f"[{pre}-acl {name} {seq}]"
                desired.append((tag, entry_to_rule(ent["entry"], ent["action"], tag, ent["remark"])))
            desired.append((deny_tag, {"type": "block", "protocol": None, "source": "any",
                                       "source_port": None, "destination": "any",
                                       "destination_port": None, "log": False,
                                       "descr": f"{deny_tag} implicit deny"}))
        managed[iid] = desired
    return {"interfaces": m["interfaces"], "gateways": m["gateways"],
            "routes": m["routes"], "managed": managed, "settings": m["settings"]}


# --------------------------------------------------------------------------
# The shell
# --------------------------------------------------------------------------

class IosShell(core.ShellBase):
    API_ERROR = "% Error: {}"
    tool = "ios-pfsense"
    ns_re = r"^\[(ext|std)-acl "

    def __init__(self, backend):
        super().__init__(backend)
        self.mode = "exec"
        self.cur_if = None
        self.cur_acl = None
        self.base = ios_model(self.live)
        self.cand = copy.deepcopy(self.base)
        self.revert_mark = None
        self.revert_timer_obj = None
        self.revert_deadline = None
        self._load_prefs()
        self.trees = {
            "exec": self._exec_tree(),
            "priv": self._priv_tree(),
            "config": self._config_tree(),
            "config-if": self._if_tree(),
            "config-acl": self._acl_tree(),
            "config-line": self._line_tree(),
        }

    @property
    def host(self):
        return self.live["hostname"]

    def prompt(self):
        h = self.host
        if self.mode == "exec":
            return f"{h}>"
        if self.mode == "priv":
            return f"{h}#"
        if self.mode == "config":
            return f"{h}(config)#"
        if self.mode == "config-if":
            return f"{h}(config-if)#"
        if self.mode == "config-line":
            return f"{h}(config-line)#"
        t = "std" if self.cand["acl_type"].get(self.cur_acl) == "standard" else "ext"
        return f"{h}(config-{t}-nacl)#"

    def root(self):
        return self.trees[self.mode]

    def preprocess(self, line):
        if self.mode.startswith("config"):
            m = re.match(r"^\s*do(\s+|$)", line)
            if m:
                return self.trees["priv"], self._expand(line[m.end():], self.trees["priv"])
            return self.root(), line
        return self.root(), self._expand(line, self.root())

    def _expand(self, line, root):
        m = WORD_RE.match(line)
        if m:
            al = self._aliases()
            if m.group(1) in al and m.group(1) not in {c.word for c in root.children}:
                return al[m.group(1)] + line[m.end():]
        return line

    def on_ctrl_c(self):
        if self.mode.startswith("config"):
            self.end()

    def on_ctrl_z(self):
        if self.mode.startswith("config"):
            self.end()

    def end(self, *_):
        self.mode, self.cur_if, self.cur_acl = "priv", None, None
        print(f"%SYS-5-CONFIG_I: Configured from console by {core.getpass.getuser()}")

    # -- staging ------------------------------------------------------------
    def stage(self, op, line):
        new = copy.deepcopy(self.cand)
        apply_op(new, op)
        self.cand = new
        self.ops.append(op)
        ctx = ""
        if self.mode == "config-if":
            ctx = f"interface {self.cand['interfaces'][self.cur_if]['name']} / "
        elif self.mode == "config-acl":
            ctx = f"ip access-list {self.cand['acl_type'][self.cur_acl]} {self.cur_acl} / "
        self.op_lines.append(ctx + line)
        self._apply_now()

    def _model(self):
        """The live firewall as IOS sees it, plus access lists that exist only in this
        session because no interface uses them yet (pfSense keeps rules only on interfaces)."""
        m = ios_model(self.live)
        for n, ents in (self.base or {}).get("acls", {}).items():
            if n not in m["acls"]:
                m["acls"][n] = copy.deepcopy(ents)
                m["acl_type"][n] = self.base["acl_type"][n]
        return m

    def _apply_now(self):
        """IOS applies each configuration line as soon as it is entered."""
        try:
            cand = replay(self._model(), self.ops)
        except CliError:
            self.ops, self.op_lines = [], []
            self.cand = copy.deepcopy(self.base)
            raise
        actions = core.plan(self.live, plan_candidate(cand), self.ns_re)
        if actions:
            with self.working(f"Applying to {self.host}"):
                ok = self.committer.commit(actions, list(self.op_lines))
            if not ok:
                self.ops, self.op_lines = [], []
                self.cand = copy.deepcopy(self.base)
                return
            self.refresh()
        base = ios_model(self.live)
        for n, ents in cand["acls"].items():
            if n not in base["acls"]:
                base["acls"][n] = copy.deepcopy(ents)
                base["acl_type"][n] = cand["acl_type"][n]
        self.base = base
        self.cand = copy.deepcopy(base)
        self.ops, self.op_lines = [], []

    def _line(self, kws, vals):
        return " ".join(kws + [str(v) for v in vals])

    # -- trees --------------------------------------------------------------
    def _show_tree(self, priv):
        s = kw("show", "Show running system information")
        acl_name = arg("word", "ACL name or number", self.show_acls)
        s.add(
            kw("access-lists", "List access lists", self.show_acls, acl_name),
            kw("ip", "IP information",
               None,
               kw("access-lists", "List IP access lists", self.show_acls,
                  arg("word", "ACL name or number", self.show_acls)),
               kw("inspect", "CBAC (Context Based Access Control) information", None,
                  kw("sessions", "Inspection sessions (pfSense states)", self.show_inspect_sessions,
                     kw("detail", "Detailed information", self.show_inspect_sessions))),
               kw("interface", "IP interface status and configuration", self.show_ip_int_brief,
                  kw("brief", "Brief summary of IP status and configuration",
                     self.show_ip_int_brief)),
               kw("route", "IP routing table", self.show_ip_route,
                  kw("connected", "Connected networks", self.show_ip_route),
                  kw("static", "Static routes", self.show_ip_route)),
               kw("arp", "IP ARP table", self.show_arp)),
            kw("arp", "ARP table", self.show_arp),
            kw("hosts", "IP domain-name, lookup style, nameservers, and host table",
               self.show_hosts),
            kw("ntp", "Network time protocol", None,
               kw("associations", "NTP associations", self.show_ntp_assoc),
               kw("status", "NTP status", self.show_ntp_status)),
            kw("processes", "Active process statistics", self.show_processes,
               kw("cpu", "Show CPU use per process", self.show_processes),
               kw("memory", "Show memory use per process", self.show_processes)),
            kw("memory", "Memory statistics", self.show_memory),
            kw("environment", "Environmental monitor statistics", self.show_environment),
            kw("inventory", "Show the physical inventory", self.show_inventory),
            kw("hardware", "Hardware status (same as show version)", self.show_version),
            kw("protocols", "Active network routing protocols", self.show_protocols),
            kw("users", "Display information about terminal lines", self.show_users),
            kw("whoami", "Info on current tty line", self.show_users),
            kw("terminal", "Display terminal configuration parameters", self.show_terminal),
            kw("aliases", "Display alias commands", self.show_aliases),
            kw("debugging", "State of each debugging option", self.show_debugging),
            kw("interfaces", "Interface status and configuration", self.show_interfaces,
               arg("word", "Interface name", self.show_interfaces)),
            kw("version", "System hardware and software status", self.show_version),
            kw("clock", "Display the system clock", self.show_clock,
               kw("detail", "Display detailed information", self.show_clock)),
            kw("history", "Display the session command history", self.show_history,
               kw("all", "Display all the commands in the history", self.show_history)),
        )
        if priv:
            s.add(
                kw("running-config", "Current operating configuration", self.show_run),
                kw("startup-config", "Contents of startup configuration", self.show_startup),
                kw("logging", "Show the contents of logging buffers", self.show_logging),
                kw("archive", "Archive of the running configuration information",
                   self.show_archive,
                   kw("log", "Show the contents of archive logging", None,
                      kw("config", "Configuration change log (commits made here)",
                         self.show_commits,
                         kw("all", "List all the commits", self.show_commits))),
                   kw("config", "Archived configuration", None,
                      kw("rollback", "Rollback confirmed change", None,
                         kw("timer", "Time left before the change rolls back",
                            self.show_rollback_timer)))),
                kw("tech-support", "Show system information for Tech-Support", self.show_tech),
            )
        return s

    def _common_exec(self):
        def src(*ch):
            return kw("source", "Specify source address or name", None,
                      arg("word", "Source address or interface name", self.ping, *ch))

        def rep(*ch):
            return kw("repeat", "Specify repeat count", None,
                      arg("num:1-100", "Repeat count", self.ping, *ch))
        return [
            kw("ping", "Send echo messages", None,
               arg("word", "Ping destination address or hostname", self.ping, rep(src()), src(rep()))),
            kw("traceroute", "Trace route to destination", None,
               arg("word", "Trace route to destination address or hostname", self.traceroute)),
            kw("terminal", "Set terminal line parameters", None,
               kw("length", "Set number of lines on a screen", None,
                  arg("num:0-512", "Number of lines on screen (0 for no pausing)",
                      self.term_length_cmd)),
               kw("width", "Set width of the display terminal", None,
                  arg("num:0-512", "Number of characters on a screen line", self.term_width_cmd)),
               kw("history", "Enable and control the command history function", self.term_hist,
                  kw("size", "Set history buffer size", None,
                     arg("num:0-256", "Size of history buffer", self.term_hist))),
               kw("monitor", "Copy debug output to the current terminal line", self.term_monitor),
               kw("no", "Negate a command or set its defaults", None,
                  kw("monitor", "Stop copying log output to this line", self.term_no_monitor),
                  kw("length", "Turn off paging", self.term_length_cmd),
                  kw("history", "Disable the command history", self.term_nohist))),
            kw("help", "Description of the interactive help system", self.help_cmd),
            kw("where", "List active connections", self.show_users),
            kw("systat", "Display information about terminal lines", self.show_users),
        ]

    def _exec_tree(self):
        return core.Node("", "").add(
            kw("enable", "Turn on privileged commands", self.enable),
            kw("exit", "Exit from the EXEC", self.logout),
            kw("logout", "Exit from the EXEC", self.logout),
            self._show_tree(False),
            *self._common_exec(),
        )

    def _priv_tree(self):
        return core.Node("", "").add(
            kw("configure", "Enter configuration mode", self.configure,
               kw("terminal", "Configure from the terminal", self.configure,
                  kw("revert", "Parameters for reverting the configuration", None,
                     kw("timer", "Set the timer for reverting the configuration", None,
                        arg("num:1-120", "Revert timer in minutes", self.configure)))),
               kw("confirm", "Confirm replacement of running-config", self.confirm_cmd),
               kw("revert", "Parameters for reverting the configuration", None,
                  kw("now", "Cancel the timed rollback and trigger the rollback immediately",
                     self.revert_now),
                  kw("timer", "Reset the rollback timer", None,
                     arg("num:1-120", "Revert timer in minutes", self.revert_timer))),
               kw("replace", "Replace the running-config with a new config file", None,
                  kw("nvram:startup-config", "Startup configuration (last 'write memory')",
                     self.config_replace,
                     kw("force", "Replace without asking", self.config_replace)))),
            kw("write", "Write running configuration to memory", self.write_mem,
               kw("memory", "Write to NV memory", self.write_mem),
               kw("terminal", "Write to terminal", self.show_run),
               kw("erase", "Erase NV memory", self.not_here(
                   "that is a factory reset; do it from the pfSense console menu."))),
            kw("copy", "Copy from one file to another", None,
               kw("running-config", "Copy from current system configuration", None,
                  kw("startup-config", "Copy to startup configuration", self.write_mem),
                  arg("word", "file:<path> on this computer", self.copy_run_file)),
               kw("startup-config", "Copy from startup configuration", None,
                  kw("running-config", "Update (merge with) current system configuration",
                     lambda v, k: self.p("% pfSense has one configuration; nothing to copy.")))),
            kw("clear", "Reset functions", None,
               kw("ip", "IP", None,
                  kw("access-list", "Clear access list statistical information", None,
                     kw("counters", "Clear access list counters", self.clear_acl_counters,
                        arg("word", "Access list name or number", self.clear_acl_counters))),
                  kw("inspect", "CBAC (Context Based Access Control)", None,
                     kw("session", "Clear an inspection session (pfSense state)", None,
                        arg("num:0-99999999", "Session number", self.clear_inspect_session))))),
            kw("reload", "Halt and perform a cold restart", self.reload),
            kw("dir", "List files on a filesystem", self.not_here("pfSense has no IOS file systems; use 'copy running-config file:<path>'."), arg("line", "", self.not_here("pfSense has no IOS file systems; use 'copy running-config file:<path>'.")), hidden=True),
            kw("more", "Display the contents of a file", self.not_here("there is no flash: here; use 'show running-config'."), arg("line", "", self.not_here("there is no flash: here; use 'show running-config'.")), hidden=True),
            kw("delete", "Delete a file", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("erase", "Erase a filesystem", self.not_here("erasing the configuration is a factory reset; do that from the pfSense console."), arg("line", "", self.not_here("erasing the configuration is a factory reset; do that from the pfSense console.")), hidden=True),
            kw("format", "Format a filesystem", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("fsck", "Fsck a filesystem", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("verify", "Verify a file", self.not_here("pfSense verifies its own packages."), arg("line", "", self.not_here("pfSense verifies its own packages.")), hidden=True),
            kw("squeeze", "Squeeze a filesystem", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("undelete", "Undelete a file", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("mkdir", "Create new directory", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("rmdir", "Remove existing directory", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("cd", "Change current directory", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("pwd", "Display current working directory", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("setup", "Run the SETUP command facility", self.not_here("use the pfSense setup wizard in the GUI."), arg("line", "", self.not_here("use the pfSense setup wizard in the GUI.")), hidden=True),
            kw("send", "Send a message to other tty lines", self.not_here("there are no other tty lines."), arg("line", "", self.not_here("there are no other tty lines.")), hidden=True),
            kw("test", "Test subsystems, memory, and interfaces", self.not_here("use 'ping' and 'traceroute'."), arg("line", "", self.not_here("use 'ping' and 'traceroute'.")), hidden=True),
            kw("upgrade", "Upgrade software", self.not_here("update pfSense from System > Update in the GUI."), arg("line", "", self.not_here("update pfSense from System > Update in the GUI.")), hidden=True),
            kw("debug", "Debugging functions", self.not_here("pfSense has no debug switches through its API; see 'show logging'."), arg("line", "", self.not_here("pfSense has no debug switches through its API; see 'show logging'.")), hidden=True),
            kw("archive", "Manage archive files", self.not_here("pfSense keeps its own configuration history: 'show archive'."), arg("line", "", self.not_here("pfSense keeps its own configuration history: 'show archive'.")), hidden=True),
            kw("monitor", "Monitoring different system events", self.not_here("use Diagnostics > Packet Capture in the GUI."), arg("line", "", self.not_here("use Diagnostics > Packet Capture in the GUI.")), hidden=True),
            kw("disconnect", "Disconnect an existing network connection", self.not_here("there are no outgoing sessions."), arg("line", "", self.not_here("there are no outgoing sessions.")), hidden=True),
            kw("disable", "Turn off privileged commands", self.disable),
            kw("enable", "Turn on privileged commands", lambda v, k: None),
            kw("exit", "Exit from the EXEC", self.logout),
            kw("logout", "Exit from the EXEC", self.logout),
            self._show_tree(True),
            *self._common_exec(),
        )

    def _config_tree(self):
        def std_entry():
            return [kw(a, f"Specify packets to {'forward' if a == 'permit' else 'reject'}", None,
                       custom("std", "", AclSpec(True, lambda: self.live["aliases"]),
                              lambda v, k, a=a: self.numbered_add(v, k, a)))
                    for a in ("permit", "deny")]

        def ext_entry():
            return [kw(a, f"Specify packets to {'forward' if a == 'permit' else 'reject'}", None,
                       custom("ext", "", AclSpec(False, lambda: self.live["aliases"]),
                              lambda v, k, a=a: self.numbered_add(v, k, a)))
                    for a in ("permit", "deny")]

        remark = kw("remark", "Access list entry comment", None,
                    arg("line", "Comment up to 100 characters", self.numbered_remark))
        acl = kw("access-list", "Add an access list entry", None,
                 arg("num:1-99", "IP standard access list", None, *std_entry(),
                     kw("remark", "Access list entry comment", None,
                        arg("line", "Comment", self.numbered_remark))),
                 arg("num:100-199", "IP extended access list", None, *ext_entry(), remark))
        route = kw("route", "Establish static routes", None,
                   arg("ip", "Destination prefix", None,
                       arg("mask", "Destination prefix mask", None,
                           arg("ip", "Forwarding router's address", self.route_add,
                               kw("name", "Specify name of the next hop", None,
                                   arg("line", "Name of the next hop", self.route_add)),
                               display="A.B.C.D"),
                           arg("word", "pfSense gateway name", self.route_add,
                               kw("name", "Specify name of the next hop", None,
                                   arg("line", "Name of the next hop", self.route_add))))))
        ip = kw("ip", "Global IP configuration subcommands", None,
                route,
                kw("domain-name", "Define the default domain name", None,
                   arg("word", "Default domain name", self.cfg_domain)),
                kw("domain", "IP DNS Resolver", None,
                   kw("name", "Define the default domain name", None,
                      arg("word", "Default domain name", self.cfg_domain))),
                kw("name-server", "Specify address of name server to use", None,
                   arg("ip", "Domain server IP address (maximum 4)", self.cfg_ns, arg("ip", "Domain server IP address (maximum 4)", self.cfg_ns, arg("ip", "Domain server IP address (maximum 4)", self.cfg_ns, arg("ip", "Domain server IP address (maximum 4)", self.cfg_ns))))),
                kw("access-list", "Named access list", None,
                   kw("extended", "Extended Access List", None,
                      arg("word", "Access-list name", self.named_acl)),
                   kw("standard", "Standard Access List", None,
                      arg("word", "Access-list name", self.named_acl))))
        no = kw("no", "Negate a command or set its defaults", None,
                kw("ip", "Global IP configuration subcommands", None,
                   kw("route", "Establish static routes", None,
                      arg("ip", "Destination prefix", None,
                          arg("mask", "Destination prefix mask", self.route_del,
                              arg("ip", "Forwarding router's address", self.route_del),
                              arg("word", "pfSense gateway name", self.route_del)))),
                   kw("access-list", "Named access list", None,
                      kw("extended", "Extended Access List", None,
                         arg("word", "Access-list name", self.acl_del)),
                      kw("standard", "Standard Access List", None,
                         arg("word", "Access-list name", self.acl_del)))),
                kw("access-list", "Add an access list entry", None,
                   arg("num:1-199", "Access list number", self.acl_del)),
                kw("hostname", "Set system's network name", self.cfg_hostname),
                kw("ntp", "Configure NTP", None,
                   kw("server", "Configure NTP server", None,
                      arg("word", "IP address or hostname of peer", self.cfg_ntp))),
                kw("logging", "Modify message logging facilities", None,
                   kw("host", "Set syslog server IP address and parameters", None,
                      arg("word", "IP address or hostname of the logging host", self.cfg_loghost)),
                   arg("ip", "IP address of the logging host", self.cfg_loghost)),
                kw("clock", "Configure time-of-day clock", None,
                   kw("timezone", "Configure time zone", self.cfg_tz)),
                kw("alias", "Create command alias", None,
                   kw("exec", "Exec mode", None,
                      arg("word", "Alias name", lambda v, k: self.cfg_alias(v + [""], k)))))
        noip = next(c for c in no.children if c.word == "ip")
        noip.add(
            kw("domain-name", "Define the default domain name", self.cfg_domain),
            kw("domain", "IP DNS Resolver", None,
               kw("name", "Define the default domain name", self.cfg_domain)),
            kw("name-server", "Specify address of name server to use", self.cfg_ns,
               arg("ip", "Domain server IP address (maximum 4)", self.cfg_ns, arg("ip", "Domain server IP address (maximum 4)", self.cfg_ns, arg("ip", "Domain server IP address (maximum 4)", self.cfg_ns, arg("ip", "Domain server IP address (maximum 4)", self.cfg_ns))))))
        clock_tz = arg("word", "Name of time zone (MST, or a named zone like America/Denver)",
                       self.cfg_tz, arg("word", "Hours offset from UTC", self.cfg_tz,
                                        arg("num:0-59", "Minutes offset from UTC", self.cfg_tz)))
        return core.Node("", "").add(
            kw("interface", "Select an interface to configure", None,
               arg("word", "Interface name (pfSense name, id or port)", self.interface)),
            ip, acl, no,
            kw("hostname", "Set system's network name", None,
               arg("word", "This system's network name", self.cfg_hostname)),
            kw("ntp", "Configure NTP", None,
               kw("server", "Configure NTP server", None,
                  arg("word", "IP address or hostname of peer", self.cfg_ntp,
                      kw("prefer", "Prefer this peer when possible", self.cfg_ntp)))),
            kw("logging", "Modify message logging facilities", None,
               kw("host", "Set syslog server IP address and parameters", None,
                  arg("word", "IP address or hostname of the logging host", self.cfg_loghost)),
               arg("ip", "IP address of the logging host", self.cfg_loghost)),
            kw("clock", "Configure time-of-day clock", None,
               kw("timezone", "Configure time zone", None, clock_tz),
               kw("set", "Set the time and date", self.clock_set,
                  arg("line", "", self.clock_set))),
            kw("line", "Configure a terminal line", None,
               kw("console", "Primary terminal line", None,
                  arg("num:0-0", "First Line number", self.cfg_line)),
               kw("vty", "Virtual terminal", None,
                  arg("num:0-15", "First Line number", self.cfg_line,
                      arg("num:0-15", "Last Line number", self.cfg_line)))),
            kw("alias", "Create command alias", None,
               kw("exec", "Exec mode", None,
                  arg("word", "Alias name", None,
                      arg("line", "The command this alias stands for", self.cfg_alias)))),
            kw("banner", "Define a login banner", self.not_here("pfSense has no login banner setting in its API."), arg("line", "", self.not_here("pfSense has no login banner setting in its API.")), hidden=True),
            kw("boot", "Modify system boot parameters", self.not_here("pfSense boots from its own loader."), arg("line", "", self.not_here("pfSense boots from its own loader.")), hidden=True),
            kw("config-register", "Define the configuration register", self.not_here("there is no configuration register."), arg("line", "", self.not_here("there is no configuration register.")), hidden=True),
            kw("service", "Modify use of network based services", self.not_here("pfSense services are set in the GUI (Services menu)."), arg("line", "", self.not_here("pfSense services are set in the GUI (Services menu).")), hidden=True),
            kw("scheduler", "Scheduler parameters", self.not_here("not an IOS kernel."), arg("line", "", self.not_here("not an IOS kernel.")), hidden=True),
            kw("memory", "Configure memory management", self.not_here("FreeBSD manages memory itself."), arg("line", "", self.not_here("FreeBSD manages memory itself.")), hidden=True),
            kw("microcode", "Configure microcode download", self.not_here("there is no microcode."), arg("line", "", self.not_here("there is no microcode.")), hidden=True),
            kw("diagnostic", "Configure diagnostic attributes", self.not_here("not available."), arg("line", "", self.not_here("not available.")), hidden=True),
            kw("hw-module", "Control of individual components", self.not_here("not available."), arg("line", "", self.not_here("not available.")), hidden=True),
            kw("file", "Adjust file system parameters", self.not_here("there is no flash: here."), arg("line", "", self.not_here("there is no flash: here.")), hidden=True),
            kw("parser", "Configure parser", self.not_here("this CLI's parser has no settings."), arg("line", "", self.not_here("this CLI's parser has no settings.")), hidden=True),
            kw("menu", "Define a user-interface menu", self.not_here("not available."), arg("line", "", self.not_here("not available.")), hidden=True),
            kw("macro", "Macro configuration", self.not_here("use 'alias exec'."), arg("line", "", self.not_here("use 'alias exec'.")), hidden=True),
            kw("errdisable", "Error disable", self.not_here("pfSense has no err-disable state."), arg("line", "", self.not_here("pfSense has no err-disable state.")), hidden=True),
            kw("downward-compatible-config", "Generate a configuration compatible with older software", self.not_here("not available."), arg("line", "", self.not_here("not available.")), hidden=True),
            kw("define", "Interface range macro definition", self.not_here("configure interfaces one at a time."), arg("line", "", self.not_here("configure interfaces one at a time.")), hidden=True),
            kw("default", "Set a command to its defaults", self.not_here("use the 'no' form of the command."), arg("line", "", self.not_here("use the 'no' form of the command.")), hidden=True),
            kw("prompt", "Set system's prompt", self.not_here("the prompt follows the pfSense hostname."), arg("line", "", self.not_here("the prompt follows the pfSense hostname.")), hidden=True),
            kw("archive", "Archive the configuration", self.cfg_archive, arg("line", "", self.cfg_archive), hidden=True),
            kw("username", "Establish User Name Authentication", self.not_here("manage users in System > User Manager."), arg("line", "", self.not_here("manage users in System > User Manager.")), hidden=True),
            kw("enable", "Modify enable password parameters", self.not_here("privileged mode is protected by the API key."), arg("line", "", self.not_here("privileged mode is protected by the API key.")), hidden=True),
            kw("snmp-server", "Modify SNMP engine parameters", self.not_here("set SNMP in Services > SNMP."), arg("line", "", self.not_here("set SNMP in Services > SNMP.")), hidden=True),
            kw("end", "Exit from configure mode", self.end),
            kw("exit", "Exit from configure mode", self.exit_cfg),
            kw("do", "To run exec commands in config mode", None,
               arg("line", "Exec command", None)),
        )

    def _if_tree(self):
        return core.Node("", "").add(
            kw("shutdown", "Shutdown the selected interface", self.if_shut),
            kw("description", "Interface specific description", None,
               arg("line", "Up to 240 characters describing this interface", self.if_descr)),
            kw("ip", "Interface Internet Protocol config commands", None,
               kw("address", "Set the IP address of an interface", None,
                  arg("ip", "IP address", None,
                      arg("mask", "IP subnet mask", self.if_addr))),
               kw("access-group", "Specify access control for packets", None,
                  arg("word", "Access-list name or number", None,
                      kw("in", "inbound packets", self.if_bind),
                      kw("out", "outbound packets", self.if_bind_out)))),
            kw("no", "Negate a command or set its defaults", None,
               kw("shutdown", "Shutdown the selected interface", self.if_noshut),
               kw("description", "Interface specific description", self.if_descr),
               kw("ip", "Interface Internet Protocol config commands", None,
                  kw("access-group", "Specify access control for packets", None,
                     arg("word", "Access-list name or number", None,
                         kw("in", "inbound packets", self.if_unbind))))),
            kw("interface", "Select an interface to configure", None,
               arg("word", "Interface name", self.interface)),
            kw("exit", "Exit from interface configuration mode", self.exit_cfg),
            kw("end", "Exit from configure mode", self.end),
            kw("do", "To run exec commands in config mode", None, arg("line", "Exec command")),
        )

    def _line_tree(self):
        return core.Node("", "").add(
            kw("exec-timeout", "Set the EXEC timeout", None,
               arg("num:0-35791", "Timeout in minutes (0 = never)", self.line_exec_timeout,
                   arg("num:0-2147483", "Timeout in seconds", self.line_exec_timeout))),
            kw("length", "Set number of lines on a screen", None,
               arg("num:0-512", "Number of lines on screen (0 for no pausing)", self.line_length)),
            kw("width", "Set width of the display terminal", None,
               arg("num:0-512", "Number of characters on a screen line", self.line_width)),
            kw("history", "Enable and control the command history function", self.line_history,
               kw("size", "Set history buffer size", None,
                  arg("num:0-256", "Size of history buffer", self.line_history))),
            kw("logging", "Modify message logging facilities", None,
               kw("synchronous", "Synchronized message output", self.line_noop)),
            kw("no", "Negate a command or set its defaults", None,
               kw("exec-timeout", "Set the EXEC timeout", self.line_exec_timeout),
               kw("length", "Set number of lines on a screen", self.line_length),
               kw("width", "Set width of the display terminal", self.line_width),
               kw("history", "Enable and control the command history function", self.line_history)),
            kw("exit", "Exit from line configuration mode", self.exit_cfg),
            kw("end", "Exit from configure mode", self.end),
            kw("do", "To run exec commands in config mode", None, arg("line", "Exec command")),
        )

    def _acl_tree(self):
        def entries(std):
            return [kw(a, f"Specify packets to {'forward' if a == 'permit' else 'reject'}", None,
                       custom("spec", "", AclSpec(std, lambda: self.live["aliases"]),
                              lambda v, k, a=a: self.named_add(v, k, a)))
                    for a in ("permit", "deny")]
        # one tree serves both kinds: the AclSpec is chosen at parse time
        root = core.Node("", "")
        self._acl_std_nodes = entries(True)
        self._acl_ext_nodes = entries(False)
        seq = arg("num:1-2147483646", "Sequence Number", None)
        root.add(
            seq,
            kw("remark", "Access list entry comment", None,
               arg("line", "Comment up to 100 characters", self.named_remark)),
            kw("no", "Negate a command or set its defaults", None,
               arg("num:1-2147483646", "Sequence Number", self.named_del_seq)),
            kw("exit", "Exit from access-list configuration mode", self.exit_cfg),
            kw("end", "Exit from configure mode", self.end),
            kw("do", "To run exec commands in config mode", None, arg("line", "Exec command")),
        )
        self._acl_root = root
        self._acl_seq = seq
        return root

    def _sync_acl_tree(self):
        """Point the ACL-mode permit/deny nodes at the right (std/ext) parser."""
        std = self.cand["acl_type"].get(self.cur_acl) == "standard"
        nodes = self._acl_std_nodes if std else self._acl_ext_nodes
        root = self._acl_root
        root.children = [c for c in root.children if c.word not in ("permit", "deny")] + nodes
        self._acl_seq.children = nodes
        no = next(c for c in root.children if c.word == "no")
        no.children = [no.children[0]] + [
            kw(a, f"Remove a matching {a} entry", None,
               custom("spec", "", AclSpec(std, lambda: self.live["aliases"]),
                      lambda v, k, a=a: self.named_del_entry(v, k, a)))
            for a in ("permit", "deny")]

    # -- exec / priv commands ----------------------------------------------
    def enable(self, v, k):
        self.mode = "priv"

    def disable(self, v, k):
        self.mode = "exec"

    def logout(self, v, k):
        self.running = False

    def on_exit(self):
        self.term_no_monitor([], [])
        if self.revert_mark is not None:
            # The router would roll back when the timer ran out; this program ends with the session.
            self.p("Rollback Confirmed Change: the revert timer is still running and this session "
                   "is ending.")
            if self.ask("Keep the changes (configure confirm)? [no]: ", default="n"):
                self.confirm_cmd([], [])
            else:
                self.revert_now([], [])
            self.flush()
        super().on_exit()

    def configure(self, v, k):
        if "revert" in k:
            self.p("Rollback Confirmed Change: Backing up current running config")
            self._arm_revert(int(v[0]))
        self.refresh()
        self.base = self._model()
        self.cand = copy.deepcopy(self.base)
        self.p("Enter configuration commands, one per line.  End with CNTL/Z.")
        self.mode = "config"

    def exit_cfg(self, v, k):
        if self.mode == "config":
            self.end()
        else:
            self.mode, self.cur_if, self.cur_acl = "config", None, None

    # -- show ---------------------------------------------------------------
    def show_version(self, v, k):
        self.refresh()
        s = self._system() or {}
        ver = self.live["version"]
        self.p(f"pfSense Software, Version {ver}")
        self.p("Technical Support: https://www.netgate.com/support")
        self.p("")
        self.p(f"ROM: {s.get('bios_vendor') or 'Bootstrap'}, Version {s.get('bios_version') or ver}")
        self.p("")
        self.p(f"{self.host} uptime is {ios_uptime(s.get('uptime'))}")
        self.p("System returned to ROM by power-on")
        self.p(f'System image file is "pfSense-{ver}"')
        self.p("")
        cpu = s.get("cpu_model") or "unknown CPU"
        self.p(f"{s.get('platform') or 'pfSense'} ({cpu}) processor with {s.get('cpu_count', 1)} "
               f"CPU(s) and {s.get('mem_usage', '?')}% of memory in use.")
        self.p(f"Processor board ID {s.get('serial') or s.get('netgate_id') or 'unknown'}")
        n = len(self.live["interfaces"])
        self.p(f"{n} interface{'s' if n != 1 else ''}")
        self.p(f"{s.get('disk_usage', '?')}% of disk in use.")
        self.p("")
        self.p("Configuration register is 0x2102")

    def show_clock(self, v, k):
        try:
            t = self.backend.shell('date "+%H:%M:%S.000 %Z %a %b %d %Y"', 20).strip()
        except core.ApiError:
            t = dt.datetime.now().astimezone().strftime("%H:%M:%S.000 %a %b %d %Y")
        synced = bool(self.live["settings"].get("ntp"))
        self.p(("" if synced else "*") + t)
        if k and k[-1] == "detail":
            self.p("Time source is NTP" if synced else "No time source")

    def show_history(self, v, k):
        for h in self.reader.history[-max(self.reader.history_size, 1):]:
            self.p("  " + h)

    def _iface_ip(self, it):
        if it["typev4"] == "static" and it["ipaddr"]:
            return it["ipaddr"], it["subnet"]
        return it.get("live_ip"), it.get("live_subnet")

    def show_ip_int_brief(self, v, k):
        self.refresh()
        self.p(f"{'Interface':<23}{'IP-Address':<16}{'OK?':<4}{'Method':<7}"
               f"{'Status':<22}Protocol")
        for it in self.live["interfaces"].values():
            ip, _ = self._iface_ip(it)
            method = {"static": "manual", "dhcp": "DHCP"}.get(it["typev4"], "unset")
            if not it["enable"]:
                st, pr = "administratively down", "down"
            elif it["status"] == "up":
                st, pr = "up", "up"
            else:
                st, pr = "down", "down"
            self.p(f"{it['name'][:22]:<23}{(ip or 'unassigned'):<16}{'YES':<4}{method:<7}"
                   f"{st:<22}{pr}")

    def show_interfaces(self, v, k):
        self.refresh()
        m = ios_model(self.live)
        ids = [find_iface(m, v[0])] if v else list(m["interfaces"])
        stats = {x.get("hwif"): x for x in self.backend.get("status/interfaces") or []}
        for iid in ids:
            it = m["interfaces"][iid]
            up = it["enable"] and it["status"] == "up"
            st = "administratively down" if not it["enable"] else ("up" if up else "down")
            x = stats.get(it["hwif"], {})
            mac = cisco_mac(it["mac"]) if it["mac"] else None
            self.p(f"{it['name']} is {st}, line protocol is {'up' if up else 'down'} ")
            self.p(f"  Hardware is {it['hwif'] or 'unknown'}"
                   + (f", address is {mac} (bia {mac})" if mac else ""))
            self.p(f"  Description: pfSense {iid}")
            ip, pfx = self._iface_ip(it)
            if ip and pfx:
                self.p(f"  Internet address is {ip}/{pfx}")
            mbps, duplex = media_speed(x.get("media"))
            self.p(f"  MTU {x.get('mtu') or 1500} bytes, BW {mbps * 1000} Kbit/sec, DLY 10 usec, ")
            self.p("     reliability 255/255, txload 1/255, rxload 1/255")
            self.p("  Encapsulation ARPA, loopback not set")
            self.p("  Keepalive set (10 sec)")
            self.p(f"  {duplex.capitalize()}-duplex, {mbps}Mb/s, media type is {x.get('media') or 'unknown'}")
            self.p("  ARP type: ARPA, ARP Timeout 04:00:00")
            self.p(f"     {x.get('inpkts', 0)} packets input, {x.get('inbytes', 0)} bytes, 0 no buffer")
            self.p(f"     {x.get('inerrs', 0)} input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored")
            self.p(f"     {x.get('outpkts', 0)} packets output, {x.get('outbytes', 0)} bytes, 0 underruns")
            self.p(f"     {x.get('outerrs', 0)} output errors, {x.get('collisions', 0)} collisions, "
                   f"0 interface resets")

    def show_ip_route(self, v, k):
        self.refresh()
        only = k[-1] if k and k[-1] in ("connected", "static") else None
        self.p("Codes: L - local, C - connected, S - static, R - RIP, M - mobile, B - BGP")
        self.p("       D - EIGRP, EX - EIGRP external, O - OSPF, IA - OSPF inter area ")
        self.p("       N1 - OSPF NSSA external type 1, N2 - OSPF NSSA external type 2")
        self.p("       E1 - OSPF external type 1, E2 - OSPF external type 2")
        self.p("       i - IS-IS, su - IS-IS summary, L1 - IS-IS level-1, L2 - IS-IS level-2")
        self.p("       ia - IS-IS inter area, * - candidate default, U - per-user static route")
        self.p("       o - ODR, P - periodic downloaded static route, H - NHRP, l - LISP")
        self.p("       + - replicated route, % - next hop override")
        self.p("")
        routes = []   # (network, code, text after the network)
        default = None
        for gw in self.live["gateways"].values():
            if gw.get("default") and parse_ip(gw.get("gateway") or ""):
                default = gw
        st = {x.get("hwif"): x for x in self.backend.get("status/interfaces") or []}
        if default is None:
            for x in st.values():
                if parse_ip(x.get("gateway") or "") and (x.get("descr") or "").upper().startswith("WAN"):
                    default = {"gateway": x["gateway"], "ifname": x.get("descr")}
                    break
        if default:
            dname = default.get("ifname") or self.live["interfaces"].get(
                default.get("interface"), {}).get("name", "")
            self.p(f"Gateway of last resort is {default['gateway']} to network 0.0.0.0")
            routes.append((ipaddress.IPv4Network("0.0.0.0/0"), "S*",
                           f"[1/0] via {default['gateway']}"))
        else:
            self.p("Gateway of last resort is not set")
        self.p("")
        for it in self.live["interfaces"].values():
            ip, pfx = self._iface_ip(it)
            if ip and pfx and it["enable"]:
                net = ipaddress.IPv4Network(f"{ip}/{pfx}", strict=False)
                routes.append((net, "C", f"is directly connected, {it['name']}"))
                routes.append((ipaddress.IPv4Network(f"{ip}/32"), "L",
                               f"is directly connected, {it['name']}"))
        gws = self.live["gateways"]
        for r in self.live["routes"]:
            if r.get("disabled"):
                continue
            g = gws.get(r["gateway"], {})
            via = g.get("gateway") if parse_ip(g.get("gateway") or "") else r["gateway"]
            routes.append((ipaddress.IPv4Network(r["network"]), "S", f"[1/0] via {via}"))
        if only:
            routes = [r for r in routes if r[1].rstrip("*").lower() in
                      ({"connected": ("c", "l"), "static": ("s",)}[only])]
        for line in ios_route_lines(routes):
            self.p(line)

    def show_acls(self, v, k):
        self.refresh()
        m = ios_model(self.live)
        want = v[0] if v else None
        try:
            counts = core.rule_counters(self.backend)
        except core.ApiError:
            counts = {}
        trackers = {}
        for r in self.live["rules"]:
            mt = TAG_RE.match(r.get("descr") or "")
            if mt and r.get("tracker"):
                trackers.setdefault((mt.group(2), mt.group(3)), []).append(str(r["tracker"]))

        def hits(n):
            return f" ({n} match{'es' if n != 1 else ''})" if n else ""
        for name in sorted(m["acls"], key=lambda n: (not n.isdigit(), n.zfill(10))):
            if want and name.lower() != want.lower():
                continue
            typ = m["acl_type"][name]
            self.p(f"{'Standard' if typ == 'standard' else 'Extended'} IP access list {name}")
            for seq in sorted(m["acls"][name]):
                ent = m["acls"][name][seq]
                n = sum(counts.get(t, 0) for t in trackers.get((name, str(seq)), []))
                self.p(f"    {seq} {fmt_entry(ent['action'], ent['entry'], typ == 'standard')}"
                       + hits(n))
        names = {iid: it["name"] for iid, it in self.live["interfaces"].items()}
        for iid, it in self.live["interfaces"].items():
            gui = [r for r in self.live["rules"] if iid in r["interface"] and not tag_of(r)
                   and not r.get("floating")]
            name = GUI_ACL_PREFIX + it["name"]
            if not gui or (want and name.lower() != want.lower()):
                continue
            self.p(f"Extended IP access list {name}")
            for i, r in enumerate(gui, 1):
                self.p(f"    {i * 10} {self._fmt_gui_rule(r, names).split('   !')[0]}"
                       + hits(counts.get(str(r.get("tracker")), 0)))

    def _fmt_gui_rule(self, r, names):
        def a(x):
            if x in (None, "", "any"):
                return "any"
            neg = ""
            if x.startswith("!"):
                neg, x = "not ", x[1:]
            if parse_ip(x):
                return f"{neg}host {x}"
            if core.parse_cidr(x):
                return neg + fmt_addr(core.parse_cidr(x))
            if x in names:
                return f"{neg}{names[x]}-net"
            if x.endswith(":ip") and x[:-3] in names:
                return f"{neg}{names[x[:-3]]}-address"
            if x.endswith("ip") and x[:-2] in names:
                return f"{neg}{names[x[:-2]]}-address"
            if x == "(self)":
                return neg + "self"
            return f"{neg}object-group {x}"
        act = "permit" if r.get("type") == "pass" else "deny"
        proto = r.get("protocol") or "ip"
        if r.get("ipprotocol") == "inet6":
            proto = "ipv6" if proto == "ip" else f"ipv6 {proto}"
        elif r.get("ipprotocol") == "inet46":
            proto = "ip/ipv6" if proto == "ip" else f"ip/ipv6 {proto}"
        s = (f"{act} {proto} {a(r.get('source'))}{fmt_port(r.get('source_port'))} "
             f"{a(r.get('destination'))}{fmt_port(r.get('destination_port'))}")
        if r.get("disabled"):
            s += " (disabled)"
        if r.get("descr"):
            s += f"   ! {r['descr']}"
        return s

    def show_run(self, v, k):
        self.refresh()
        m = ios_model(self.live)
        st = m["settings"]
        out = ["!"]
        revs = self.backend.get("diagnostics/config_history/revisions") or []
        if revs:
            t = max(int(r.get("time") or 0) for r in revs)
            who = (max(revs, key=lambda r: int(r.get("time") or 0)).get("description") or "")
            who = who.split("@")[0].split(":")[0].strip() or "admin"
            out += [f"! Last configuration change at "
                    f"{dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime('%H:%M:%S UTC %a %b %d %Y')}"
                    f" by {who}", "!"]
        out += [f"version {self.live['version']}", "service timestamps debug datetime msec",
                "service timestamps log datetime msec", "!", f"hostname {self.host}", "!",
                "boot-start-marker", "boot-end-marker", "!"]
        tz = (st.get("timezone") or {}).get("timezone")
        if tz:
            out.append(f"clock timezone {tz}")
        dom = (st.get("hostname") or {}).get("domain")
        if dom:
            out.append(f"ip domain name {dom}")
        for ns in ((st.get("dns") or {}).get("dnsserver") or []):
            out.append(f"ip name-server {ns}")
        out.append("!")
        for iid, it in m["interfaces"].items():
            out.append(f"interface {it['name']}")
            out.append(f" description pfSense {iid} ({it['hwif']})")
            if it["typev4"] == "static" and it["ipaddr"]:
                out.append(f" ip address {it['ipaddr']} {prefix_to_mask(it['subnet'])}")
            elif it["typev4"] == "dhcp":
                out.append(" ip address dhcp")
            else:
                out.append(" no ip address")
            if m["bindings"].get(iid):
                out.append(f" ip access-group {m['bindings'][iid]} in")
            if not it["enable"]:
                out.append(" shutdown")
            out.append("!")
        out.append("ip forward-protocol nd")
        out.append("!")
        for r in m["routes"]:
            g = m["gateways"].get(r["gateway"], {})
            nh = g.get("gateway") if parse_ip(g.get("gateway") or "") else r["gateway"]
            net = ipaddress.IPv4Network(r["network"])
            line = f"ip route {net.network_address} {net.netmask} {nh}"
            if r.get("descr"):
                line += f" name {r['descr'].replace(' ', '_')}"
            out.append(line)
        out.append("!")
        for name in sorted(m["acls"], key=lambda n: (not n.isdigit(), n.zfill(10))):
            typ = m["acl_type"][name]
            std = typ == "standard"
            if name.isdigit():
                for seq in sorted(m["acls"][name]):
                    ent = m["acls"][name][seq]
                    if ent["remark"]:
                        out.append(f"access-list {name} remark {ent['remark']}")
                    out.append(f"access-list {name} {fmt_entry(ent['action'], ent['entry'], std)}")
            else:
                out.append(f"ip access-list {typ} {name}")
                for seq in sorted(m["acls"][name]):
                    ent = m["acls"][name][seq]
                    if ent["remark"]:
                        out.append(f" remark {ent['remark']}")
                    out.append(f" {seq} {fmt_entry(ent['action'], ent['entry'], std)}")
            out.append("!")
        lg = st.get("logs") or {}
        if lg.get("enableremotelogging"):
            for x in ("remoteserver", "remoteserver2", "remoteserver3"):
                if lg.get(x):
                    out.append(f"logging host {lg[x]}")
            out.append("!")
        ln = self.prefs["line"]
        out += ["!", "line con 0", " stopbits 1", "line vty 0 4"]
        if "exec_timeout" in ln:
            out.append(f" exec-timeout {ln['exec_timeout'] // 60} {ln['exec_timeout'] % 60}")
        for key in ("length", "width"):
            if key in ln:
                out.append(f" {key} {ln[key]}")
        if "history" in ln:
            out.append(f" history size {ln['history']}")
        out += [" login local", " transport input ssh", "!"]
        for t in st.get("ntp") or []:
            out.append(f"ntp server {t['timeserver']}" + (" prefer" if t.get("prefer") else ""))
        for n, c in sorted(self.prefs["aliases"].items()):
            out.append(f"alias exec {n} {c}")
        out += ["!", "end"]
        text = "\n".join(out)
        self.p("Building configuration...")
        self.p("")
        self.p(f"Current configuration : {len(text)} bytes")
        self.p(text)

    def show_commits(self, v, k):
        """show archive log config all: changes from this CLI and from pfSense's own history."""
        rows = []
        for e in self.committer.journal():
            t = e["time"]
            for c in e["commands"]:
                rows.append((t, f"{e['user']}@vty0", c.replace(" / ", "\n" + " " * 35 + "|  ")
                             + ("" if e["state"] in ("committed", "unconfirmed") else "  ! undone")))
        for r in self.backend.get("diagnostics/config_history/revisions") or []:
            d = (r.get("description") or "").strip()
            who, _, what = d.partition(": ")
            if "(" in who and "ios-pfsense" in d or "panos-pfsense" in d:
                continue
            t = dt.datetime.fromtimestamp(int(r.get("time") or 0)).isoformat()
            rows.append((t, (who or "pfSense")[:22], (what or d).strip()))
        rows.sort(key=lambda x: x[0])
        self.p(" idx   sess           user@line      Logged command")
        for i, (t, who, cmd) in enumerate(rows, 1):
            self.p(f"{i:>5}{i:>6}{who:>22}  |{cmd}")

    # -- commit / rollback -------------------------------------------------
    def write_mem(self, v, k):
        self.p("Building configuration...")
        self.prefs.setdefault("startup", {})[self.backend.label] = self.committer.last_id()
        self._save_prefs()
        self.p("[OK]")

    def _startup_mark(self):
        return self.prefs.get("startup", {}).get(self.backend.label)

    def show_startup(self, v, k):
        mark = self._startup_mark()
        if mark is None:
            self.p("startup-config is not present")
            return
        later = self._since(mark)
        if later:
            self.p(f"! {len(later)} change(s) were made after the last 'write memory'; "
                   f"'configure replace nvram:startup-config' undoes them:")
            for e in later:
                for c in e["commands"]:
                    self.p(f"!   {c}")
        self.show_run(v, k)

    def _since(self, mark):
        ids = [e["id"] for e in self.committer.journal()]
        start = ids.index(mark) + 1 if mark in ids else 0
        return [e for e in self.committer.journal()[start:]
                if e["state"] in ("committed", "unconfirmed")]

    def _revert_to(self, mark, reason):
        n, ok = self.committer.rollback_since(mark, reason=reason)
        self.refresh()
        self.base = ios_model(self.live)
        self.cand = copy.deepcopy(self.base)
        return n, ok

    def config_replace(self, v, k):
        mark = self._startup_mark()
        if mark is None:
            self.p("%Error opening nvram:startup-config (No such file or directory)")
            return
        if "force" not in k:
            if not self.ask("This will apply all necessary additions and deletions to replace the "
                            "current running configuration with the contents of the startup "
                            "configuration. Enter Y if you are sure you want to proceed. ? [no]: ",
                            default="n"):
                return
        with self.working("Replacing running-config"):
            n, ok = self._revert_to(mark, "configure replace")
        self.p("Total number of passes: 1")
        self.p("Rollback Done" if ok else "%Rollback incomplete: check the firewall")

    def _arm_revert(self, minutes):
        if self.revert_mark is None:
            self.revert_mark = self.committer.last_id()
        if self.revert_timer_obj:
            self.revert_timer_obj.cancel()
        self.revert_deadline = dt.datetime.now() + dt.timedelta(minutes=minutes)
        t = threading.Timer(minutes * 60, self._revert_expired)
        t.daemon = True
        t.start()
        self.revert_timer_obj = t

    def _revert_expired(self):
        if self.revert_mark is None:
            return
        mark, self.revert_mark, self.revert_timer_obj = self.revert_mark, None, None
        self._async_out("\nRollback Confirmed Change: Rolling to the archived configuration")
        self._revert_to(mark, "revert timer expired")
        self._async_out("Rollback Done")

    def confirm_cmd(self, v, k):
        if self.revert_mark is None:
            self.p("% No Rollback Confirmed Change pending")
            return
        if self.revert_timer_obj:
            self.revert_timer_obj.cancel()
        self.revert_mark = self.revert_timer_obj = None

    def revert_timer(self, v, k):
        if self.revert_mark is None:
            self.p("% No Rollback Confirmed Change pending")
            return
        self._arm_revert(int(v[0]))

    def revert_now(self, v, k):
        if self.revert_mark is None:
            self.p("% No Rollback Confirmed Change pending")
            return
        if self.revert_timer_obj:
            self.revert_timer_obj.cancel()
        mark, self.revert_mark, self.revert_timer_obj = self.revert_mark, None, None
        with self.working("Rolling back"):
            self._revert_to(mark, "configure revert now")
        self.p("Rollback Done")

    # -- global config ------------------------------------------------------
    def interface(self, v, k):
        iid = find_iface(self.cand, v[0])
        self.mode, self.cur_if = "config-if", iid

    def route_add(self, v, k):
        ip, mask, nh = v[0], v[1], v[2]
        descr = v[3] if len(v) > 3 else ""
        try:
            pfx = mask_to_prefix(mask)
        except ValueError:
            raise CliError("% Inconsistent address and mask")
        net = ipaddress.IPv4Network(f"{ip}/{pfx}", strict=False)
        if str(net.network_address) != ip:
            raise CliError("%Inconsistent address and mask")
        self.stage({"kind": "route_add", "network": str(net), "nexthop": nh, "descr": descr},
                   f"ip route {ip} {mask} {nh}" + (f" name {descr}" if descr else ""))

    def route_del(self, v, k):
        ip, mask = v[0], v[1]
        try:
            pfx = mask_to_prefix(mask)
        except ValueError:
            raise CliError("% Inconsistent address and mask")
        net = ipaddress.IPv4Network(f"{ip}/{pfx}", strict=False)
        nh = v[2] if len(v) > 2 else None
        self.stage({"kind": "route_del", "network": str(net), "nexthop": nh},
                   f"no ip route {ip} {mask}" + (f" {nh}" if nh else ""))

    def numbered_add(self, v, k, action):
        name = v[0]
        typ = acl_kind_for(name)
        self.stage({"kind": "acl_add", "name": name, "type": typ, "action": action,
                    "entry": v[-1], "seq": None},
                   f"access-list {name} {fmt_entry(action, v[-1], typ == 'standard')}")

    def numbered_remark(self, v, k):
        name = v[0]
        self.stage({"kind": "acl_remark", "name": name, "type": acl_kind_for(name),
                    "text": v[1][:100]}, f"access-list {name} remark {v[1]}")

    def named_acl(self, v, k):
        typ = "standard" if "standard" in k else "extended"
        name = v[0]
        if name.lower().startswith(GUI_ACL_PREFIX.lower()):
            raise CliError(f"% {name}: names starting with {GUI_ACL_PREFIX} show the rules made "
                           f"in the pfSense GUI and are read-only")
        if name.isdigit() and acl_kind_for(name) != typ:
            raise CliError(f"% {name} is a {acl_kind_for(name)} access list number.")
        if name not in self.cand["acls"] or self.cand["acl_type"].get(name) != typ:
            self.stage({"kind": "acl_new", "name": name, "type": typ},
                       f"ip access-list {typ} {name}")
        self.mode, self.cur_acl = "config-acl", name
        self._sync_acl_tree()

    def acl_del(self, v, k):
        name = v[0]
        if name not in self.cand["acls"]:
            return
        on = [self.cand["interfaces"][i]["name"] for i, n in self.cand["bindings"].items()
              if n == name]
        if on:
            self.p(f"% {name} is applied to {', '.join(on)}: its pfSense rules there will be removed.")
        self.stage({"kind": "acl_del", "name": name},
                   f"no access-list {name}" if "access-list" == k[1] else
                   f"no ip access-list {k[-1]} {name}")

    # -- named ACL mode -----------------------------------------------------
    def _typ(self):
        return self.cand["acl_type"].get(self.cur_acl, "extended")

    def named_add(self, v, k, action):
        seq = int(v[0]) if len(v) > 1 else None
        self.stage({"kind": "acl_add", "name": self.cur_acl, "type": self._typ(),
                    "action": action, "entry": v[-1], "seq": seq},
                   (f"{seq} " if seq else "") + fmt_entry(action, v[-1], self._typ() == "standard"))

    def named_remark(self, v, k):
        self.stage({"kind": "acl_remark", "name": self.cur_acl, "type": self._typ(),
                    "text": v[0][:100]}, f"remark {v[0]}")

    def named_del_seq(self, v, k):
        self.stage({"kind": "acl_del_seq", "name": self.cur_acl, "seq": int(v[0])},
                   f"no {v[0]}")

    def named_del_entry(self, v, k, action):
        self.stage({"kind": "acl_del_entry", "name": self.cur_acl, "action": action,
                    "entry": v[-1]},
                   f"no {fmt_entry(action, v[-1], self._typ() == 'standard')}")

    # -- interface mode -----------------------------------------------------
    def if_shut(self, v, k):
        self.stage({"kind": "if_enable", "iface": self.cur_if, "value": False}, "shutdown")

    def if_noshut(self, v, k):
        self.stage({"kind": "if_enable", "iface": self.cur_if, "value": True}, "no shutdown")

    def if_descr(self, v, k):
        raise CliError("% pfSense interfaces have no description field (the interface "
                       "name is its description). Rename it in the pfSense GUI.")

    def if_addr(self, v, k):
        try:
            pfx = mask_to_prefix(v[1])
        except ValueError:
            raise CliError("% Bad mask")
        self.stage({"kind": "if_addr", "iface": self.cur_if, "ip": v[0], "prefix": pfx},
                   f"ip address {v[0]} {v[1]}")

    def if_bind(self, v, k):
        name = self._acl_name(v[0])
        self.stage({"kind": "bind", "iface": self.cur_if, "name": name},
                   f"ip access-group {name} in")

    def if_bind_out(self, v, k):
        raise CliError("% Outbound access lists are not supported: pfSense filters traffic "
                       "as it enters an interface. Apply the list 'in' on the source side.")

    def if_unbind(self, v, k):
        name = self._acl_name(v[0])
        self.p(f"% The pfSense rules for {name} on this interface are removed.")
        self.stage({"kind": "unbind", "iface": self.cur_if, "name": name},
                   f"no ip access-group {name} in")

    # -- local preferences (line settings and aliases live on this computer) --
    def _load_prefs(self):
        try:
            with open(PREFS_FILE, encoding="utf-8") as f:
                self.prefs = json.load(f)
        except (OSError, ValueError):
            self.prefs = {}
        self.prefs.setdefault("aliases", {})
        self.prefs.setdefault("line", {})
        ln = self.prefs["line"]
        self.reader.idle_timeout = int(ln.get("exec_timeout", 0))
        self.reader.history_size = int(ln.get("history", 20))
        self.term_length = int(ln.get("length", 24))
        self.term_width = int(ln.get("width", 80))

    def _save_prefs(self):
        os.makedirs(os.path.dirname(PREFS_FILE), exist_ok=True)
        with open(PREFS_FILE, "w", encoding="utf-8") as f:
            json.dump(self.prefs, f, indent=1)

    def _aliases(self):
        a = dict(DEFAULT_ALIASES)
        a.update(self.prefs["aliases"])
        return a

    # -- terminal (session only, like IOS) ---------------------------------
    def term_length_cmd(self, v, k):
        self.term_length = 0 if "no" in k else int(v[0])

    def term_width_cmd(self, v, k):
        self.term_width = int(v[0])

    def term_hist(self, v, k):
        if v:
            self.reader.history_size = int(v[0])

    def term_nohist(self, v, k):
        self.reader.history_size = 0
        self.reader.history = []

    def show_terminal(self, v, k):
        to = self.reader.idle_timeout
        self.p(f'Line 2, Location: "", Type: "{os.environ.get("TERM", "vt100")}"')
        self.p(f"Length: {self.term_length} lines, Width: {self.term_width} columns")
        self.p("Status: PSI Enabled, Ready, Active, No Exit Banner, Automore On")
        self.p("Capabilities: none")
        self.p("Modem state: Idle")
        self.p("Editing is enabled.")
        self.p(f"History is {'enabled' if self.reader.history_size else 'disabled'}, "
               f"history size is {self.reader.history_size}.")
        self.p("DNS resolution in show commands is enabled")
        self.p("Full user help is disabled")
        self.p("Allowed input transports are ssh.")
        self.p("Allowed output transports are none.")
        self.p("Preferred transport is ssh.")
        self.p("No output characters are padded")
        self.p("No special data dispatching characters")
        self.p("Timeouts:      Idle EXEC    Idle Session   Modem Answer  Session   Dispatch")
        idle = "never" if not to else f"{to // 3600:02}:{to % 3600 // 60:02}:{to % 60:02}"
        self.p(f"               {idle:<13}never                        none     not set")

    # -- help / aliases -----------------------------------------------------
    def help_cmd(self, v, k):
        self.p("Help may be requested at any point in a command by entering")
        self.p("a question mark '?'.  If nothing matches, the help list will")
        self.p("be empty and you must backup until entering a '?' shows the")
        self.p("available options.")
        self.p("Two styles of help are provided:")
        self.p("1. Full help is available when you are ready to enter a")
        self.p("   command argument (e.g. 'show ?') and describes each possible")
        self.p("   argument.")
        self.p("2. Partial help is provided when an abbreviated argument is entered")
        self.p("   and you want to know what arguments match the input")
        self.p("   (e.g. 'show pr?'.)")
        self.p("Tab completes a keyword. Configuration lines take effect when entered.")

    def show_aliases(self, v, k):
        self.p("Exec mode aliases:")
        for n, c in sorted(self._aliases().items()):
            self.p(f"  {n:<20}{c}")

    def cfg_alias(self, v, k):
        name, cmd = v[0], v[1]
        if "no" in k:
            if self.prefs["aliases"].pop(name, None) is None:
                raise CliError(f"% No alias {name}")
        else:
            self.prefs["aliases"][name] = cmd
        self._save_prefs()

    def show_debugging(self, v, k):
        self.p("pfSense has no debug switches through the REST API; nothing is being debugged.")

    # -- line configuration (saved on this computer) -------------------------
    def cfg_line(self, v, k):
        self.mode = "config-line"

    def line_exec_timeout(self, v, k):
        if "no" in k:
            secs = 10 * 60
        else:
            secs = int(v[0]) * 60 + (int(v[1]) if len(v) > 1 else 0)
        self.prefs["line"]["exec_timeout"] = secs
        self.reader.idle_timeout = secs
        self._save_prefs()

    def line_length(self, v, k):
        n = 24 if "no" in k else int(v[0])
        self.prefs["line"]["length"] = self.term_length = n
        self._save_prefs()

    def line_width(self, v, k):
        n = 80 if "no" in k else int(v[0])
        self.prefs["line"]["width"] = self.term_width = n
        self._save_prefs()

    def line_history(self, v, k):
        n = 0 if "no" in k else (int(v[0]) if v else 20)
        self.prefs["line"]["history"] = self.reader.history_size = n
        self._save_prefs()

    def line_noop(self, v, k):
        self.p("% Accepted. (This CLI already redraws your line after messages.)")

    # -- system settings (staged, applied on commit) -------------------------
    def cfg_hostname(self, v, k):
        name = "pfSense" if "no" in k else v[0]
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", name):
            raise CliError("% Invalid hostname: use letters, digits and '-' (no dots); "
                           "set the domain with 'ip domain-name'.")
        self.stage({"kind": "set", "key": "hostname", "field": "hostname", "value": name},
                   "no hostname" if "no" in k else f"hostname {name}")

    def cfg_domain(self, v, k):
        dom = v[0] if v else "home.arpa"
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", dom):
            raise CliError("% Invalid domain name")
        self.stage({"kind": "set", "key": "hostname", "field": "domain", "value": dom},
                   "no ip domain-name" if "no" in k else f"ip domain-name {dom}")

    def cfg_ns(self, v, k):
        if "no" in k:
            self.stage({"kind": "ns_del", "servers": list(v)},
                       "no ip name-server" + "".join(f" {x}" for x in v))
        else:
            self.stage({"kind": "ns_add", "servers": list(v)},
                       "ip name-server " + " ".join(v))

    def cfg_ntp(self, v, k):
        host = v[0]
        if not HOST_RE.fullmatch(host):
            raise CliError("% Invalid NTP server address")
        if "no" in k:
            self.stage({"kind": "ntp_del", "server": host}, f"no ntp server {host}")
        else:
            self.stage({"kind": "ntp_add", "server": host, "prefer": "prefer" in k},
                       f"ntp server {host}" + (" prefer" if "prefer" in k else ""))

    def cfg_loghost(self, v, k):
        host = v[0]
        if not HOST_RE.fullmatch(host):
            raise CliError("% Invalid logging host")
        word = "logging host " if "host" in k else "logging "
        if "no" in k:
            self.stage({"kind": "log_del", "server": host}, f"no {word}{host}")
        else:
            self.stage({"kind": "log_add", "server": host}, f"{word}{host}")

    def cfg_tz(self, v, k):
        if "no" in k:
            tz = "Etc/UTC"
        elif "/" in v[0] or v[0].upper() == "UTC" and len(v) == 1:
            tz = "Etc/UTC" if v[0].upper() == "UTC" else v[0]
        elif len(v) >= 2:
            try:
                hrs = int(v[1])
            except ValueError:
                raise CliError("% Hours offset must be a number from -23 to 23")
            mins = int(v[2]) if len(v) > 2 else 0
            if mins:
                raise CliError("% pfSense needs a named time zone for offsets with minutes: "
                               "use for example 'clock timezone Asia/Kolkata'.")
            if not -14 <= hrs <= 12:
                raise CliError("% Hours offset must be from -14 to 12")
            tz = "Etc/UTC" if hrs == 0 else f"Etc/GMT{'+' if hrs < 0 else '-'}{abs(hrs)}"
            self.p(f"% pfSense will use {tz} ({v[0]} {hrs:+d}). For daylight saving, use a "
                   f"named zone such as America/Denver.")
        else:
            raise CliError("% Give the hours offset (clock timezone MST -7) or a named zone "
                           "(clock timezone America/Denver).")
        self.stage({"kind": "set", "key": "timezone", "field": "timezone", "value": tz},
                   "no clock timezone" if "no" in k else "clock timezone " + " ".join(v))

    def cfg_archive(self, v, k):
        self.p("% Every change is archived already: see 'show archive log config all' and "
               "'show archive' (pfSense configuration history).")

    def clock_set(self, v, k):
        raise CliError("% pfSense sets its clock from NTP. Use 'ntp server <address>' instead.")

    # -- exec diagnostics ----------------------------------------------------
    def _src_ip(self, src):
        if parse_ip(src):
            return src
        m = ios_model(self.live)
        it = m["interfaces"][find_iface(m, src)]
        ip, _ = self._iface_ip(it)
        if not ip:
            raise CliError(f"% {it['name']} has no IPv4 address")
        return ip

    def ping(self, v, k):
        host = v[0]
        if not HOST_RE.fullmatch(host):
            raise CliError("% Unrecognized host or address.")
        opts = dict(zip([w for w in k if w in ("repeat", "source")], v[1:]))
        n = int(opts.get("repeat", 5))
        body = {"host": host, "count": n}
        if "source" in opts:
            body["source_address"] = self._src_ip(opts["source"])
        self.p("Type escape sequence to abort.")
        self.p(f"Sending {n}, 56-byte ICMP Echos to {host}, timeout is 2 seconds:")
        if "source" in opts:
            self.p(f"Packet sent with a source address of {body['source_address']}")
        self.flush()
        d = self.backend.post("diagnostics/ping", body, timeout=n * 3 + 15) or {}
        out = d.get("output") or ""
        got = {int(m.group(1)) for m in re.finditer(r"icmp_seq=(\d+)", out)}
        self.p("".join("!" if i in got else "." for i in range(n)))
        pct = 100 * len(got) // n if n else 0
        line = f"Success rate is {pct} percent ({len(got)}/{n})"
        rt = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)", out)
        if rt and got:
            line += ", round-trip min/avg/max = " + "/".join(
                str(round(float(x))) for x in rt.groups()) + " ms"
        self.p(line)

    def traceroute(self, v, k):
        host = v[0]
        if not HOST_RE.fullmatch(host):
            raise CliError("% Unrecognized host or address.")
        self.p("Type escape sequence to abort.")
        self.p(f"Tracing the route to {host}")
        self.p("VRF info: (vrf in name/id, vrf out name/id)")
        self.flush()
        d = self.backend.post("diagnostics/command_prompt",
                              {"command": f"traceroute -I -n -w 1 -q 3 -m 15 {host}"}, timeout=90) or {}
        for l in (d.get("output") or "").splitlines()[1:]:
            m = re.match(r"\s*(\d+)\s+(.*)$", l)
            if not m:
                continue
            hop, rest = m.groups()
            addr = re.search(r"\d+\.\d+\.\d+\.\d+", rest)
            times = [f"{round(float(t))} msec" for t in re.findall(r"([\d.]+) ms", rest)]
            stars = ["*"] * rest.count("*")
            self.p(f" {hop:>2} {addr.group() + ' ' if addr else ''}{' '.join(times + stars)}")

    def reload(self, v, k):
        if self.revert_mark is not None:
            raise CliError("% A Rollback Confirmed Change is pending: 'configure confirm' or "
                           "'configure revert now' first.")
        if not self.ask(f"Proceed with reload of {self.host}? [confirm]", default="n"):
            return
        self.backend.post("diagnostics/reboot", {})
        core.audit(self.tool, self.backend.label, "reload")
        self.p(f"% {self.host} is rebooting. This session ends now.")
        self.running = False

    def copy_run_file(self, v, k):
        path = v[0]
        if path.lower().startswith("file:"):
            path = path[5:]
        path = os.path.expanduser(path)
        self.capture = []
        try:
            self.show_run([], [])
        finally:
            lines, self.capture = self.capture, None
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
        except OSError as e:
            raise CliError(f"%Error opening {path} ({e.strerror})")
        self.p(f"{sum(len(l) + 1 for l in lines)} bytes copied to {path}")

    # -- more show commands -------------------------------------------------
    def _system(self):
        try:
            return self.backend.get("status/system") or {}
        except core.ApiError:
            return {}

    def show_processes(self, v, k):
        s = self._system() or {}
        la = s.get("cpu_load_avg") or [0, 0, 0]
        cpu = round(float(s.get("cpu_usage") or 0))
        self.p(f"CPU utilization for five seconds: {cpu}%/0%; one minute: "
               f"{round(float(la[0]) * 100 / max(int(s.get('cpu_count') or 1), 1))}%; "
               f"five minutes: {round(float(la[1]) * 100 / max(int(s.get('cpu_count') or 1), 1))}%")
        self.p(" PID Runtime(ms)     Invoked      uSecs   5Sec   1Min   5Min TTY Process ")
        for p in self._ps():
            self.p(f"{p['pid']:>4} {p['ms']:>11} {0:>11} {0:>10} {p['cpu']:>5.2f}% {p['cpu']:>5.2f}% "
                   f"{p['cpu']:>5.2f}% {0:>3} {p['comm']} ")

    def _ps(self):
        try:
            out = self.backend.shell("ps -axo pid,time,pcpu,rss,comm", 30)
        except core.ApiError:
            return []
        rows = []
        for l in out.splitlines()[1:]:
            f = l.split(None, 4)
            if len(f) < 5:
                continue
            mins, _, secs = f[1].partition(":")
            try:
                ms = int((int(mins) * 60 + float(secs)) * 1000)
            except ValueError:
                ms = 0
            rows.append({"pid": int(f[0]), "ms": ms, "cpu": float(f[2]), "rss": int(f[3]) * 1024,
                         "comm": f[4]})
        return sorted(rows, key=lambda r: -r["cpu"])

    def show_memory(self, v, k):
        s = self._system() or {}
        try:
            total = int(self.backend.shell("sysctl -n hw.physmem", 20).strip())
        except (core.ApiError, ValueError):
            total = 0
        used = total * int(s.get("mem_usage") or 0) // 100
        self.p(f"{'':<16}{'Head':>8}{'Total(b)':>12}{'Used(b)':>12}{'Free(b)':>12}"
               f"{'Lowest(b)':>12}{'Largest(b)':>12}")
        self.p(f"{'Processor':<12}{'00000000':>12}{total:>12}{used:>12}{total - used:>12}"
               f"{total - used:>12}{total - used:>12}")

    def show_environment(self, v, k):
        s = self._system() or {}
        t = s.get("temp_c")
        if t is None:
            self.p("% Environmental monitoring is not supported on this platform")
            return
        self.p("SYSTEM TEMPERATURE is OK")
        self.p(f"System Temperature Value: {t} Degree Celsius")

    def show_inventory(self, v, k):
        s = self._system() or {}
        self.p(f'NAME: "Chassis", DESCR: "{s.get("platform") or "pfSense"}"')
        self.p(f"PID: pfSense-{self.live['version']} , VID: V01  , "
               f"SN: {s.get('serial') or s.get('netgate_id') or ''}")
        self.p("")
        self.p(f'NAME: "CPU 0", DESCR: "{s.get("cpu_model") or "CPU"}"')
        self.p(f"PID: CPU x{s.get('cpu_count', 1)}  , VID:      , SN: ")
        for it in self.live["interfaces"].values():
            self.p("")
            self.p(f'NAME: "{it["name"]}", DESCR: "{it["hwif"]}"')
            self.p(f"PID: {it['hwif']}  , VID:      , SN: {cisco_mac(it['mac']) if it['mac'] else ''}")

    def show_protocols(self, v, k):
        self.refresh()
        self.p("Global values:")
        self.p("  Internet Protocol routing is enabled")
        for it in self.live["interfaces"].values():
            up = it["enable"] and it["status"] == "up"
            st = "administratively down" if not it["enable"] else ("up" if up else "down")
            self.p(f"{it['name']} is {st}, line protocol is {'up' if up else 'down'}")
            ip, pfx = self._iface_ip(it)
            if ip and pfx:
                self.p(f"  Internet address is {ip}/{pfx}")

    def show_users(self, v, k):
        self.p("    Line       User       Host(s)              Idle       Location")
        self.p(f"*  2 vty 0     {self.user if hasattr(self, 'user') else core.getpass.getuser():<10} "
               f"{'idle':<20} 00:00:00   {self.backend.label}")
        self.p("")
        self.p("  Interface    User               Mode         Idle     Peer Address")

    def show_arp(self, v, k):
        self.p(f"{'Protocol':<10}{'Address':<17}{'Age (min)':<11}{'Hardware Addr':<16}"
               f"{'Type':<7}Interface")
        for e in self.backend.get("diagnostics/arp_table") or []:
            mac = (e.get("mac_address") or "").replace(":", "").lower()
            mac = ".".join(mac[i:i + 4] for i in (0, 4, 8)) if len(mac) == 12 else mac
            m = re.search(r"(\d+) seconds", e.get("expires") or "")
            age = "-" if e.get("permanent") or not m else str(max(0, (1200 - int(m.group(1))) // 60))
            self.p(f"{'Internet':<10}{e.get('ip_address', ''):<17}{age:>9}  {mac:<16}"
                   f"{'ARPA':<7}{e.get('interface', '')}")

    def show_hosts(self, v, k):
        st = self.live["settings"]
        dom = (st.get("hostname") or {}).get("domain")
        ns = (st.get("dns") or {}).get("dnsserver") or []
        self.p(f"Default domain is {dom or 'not set'}")
        self.p("Name/address lookup uses domain service")
        self.p(f"Name servers are {', '.join(ns) if ns else 'not set'}")
        self.p("")
        self.p("Codes: UN - unknown, EX - expired, OK - OK, ?? - revalidate")
        self.p("       temp - temporary, perm - permanent")
        self.p("       NA - Not Applicable None - Not defined")
        self.p("")
        self.p(f"{'Host':<34}{'Port':<6}{'Flags':<12}{'Age':<4}{'Type':<5}Address(es)")
        for h in (self.live.get("objects") or {}).get("host_override") or []:
            name = ".".join(x for x in (h.get("host"), h.get("domain")) if x)
            addrs = h.get("ip") or []
            if isinstance(addrs, str):
                addrs = [addrs]
            self.p(f"{name[:33]:<34}{'None':<6}{'(perm, OK)':<12}{'0':<4}{'IP':<5}{' '.join(addrs)}")

    def _ntpq(self):
        try:
            d = self.backend.post("diagnostics/command_prompt", {"command": "ntpq -pn"}, timeout=30)
            return [l for l in (d or {}).get("output", "").splitlines()
                    if l and not l.startswith(("=", "     remote"))]
        except core.ApiError:
            return None

    def show_ntp_assoc(self, v, k):
        rows = self._ntpq()
        if rows is None:
            self.p("% The NTP daemon could not be asked; configured servers:")
            for t in self.live["settings"].get("ntp") or []:
                self.p(f"  {t['timeserver']}{' (prefer)' if t.get('prefer') else ''}")
            return
        self.p(f"  {'address':<17}{'ref clock':<16}{'st':>3}{'when':>6}{'poll':>6}{'reach':>6}"
               f"{'delay':>9}{'offset':>9}{'disp':>8}")
        for r in rows:
            mark, f = r[0], r[1:].split()
            if len(f) < 10:
                continue
            sym = {"*": "*~", "+": "+~", "-": "-~", "x": "x~", "#": "#~"}.get(mark, " ~")
            self.p(f"{sym}{f[0][:16]:<17}{f[1][:15]:<16}{f[2]:>3}{f[4]:>6}{f[5]:>6}{f[6]:>6}"
                   f"{f[7]:>9}{f[8]:>9}{f[9]:>8}")
        self.p(" * sys.peer, # selected, + candidate, - outlyer, x falseticker, ~ configured")

    def show_ntp_status(self, v, k):
        peers = self._ntpq() or []
        sel = next((l for l in peers if l.startswith("*")), None)
        if not sel:
            self.p("Clock is unsynchronized, stratum 16, no reference clock")
            return
        f = sel[1:].split()
        self.p(f"Clock is synchronized, stratum {int(f[2]) + 1}, reference is {f[0]}")
        self.p(f"clock offset is {float(f[8]):.4f} msec, root delay is {float(f[7]):.2f} msec")
        self.p(f"root dispersion is {float(f[9]):.2f} msec, peer dispersion is {float(f[9]):.2f} msec")
        self.p(f"system poll interval is {f[5]}, last update was {f[4]} sec ago.")

    def show_logging(self, v, k):
        ls = self.live["settings"].get("logs") or {}
        hosts = [ls.get(x) for x in ("remoteserver", "remoteserver2", "remoteserver3") if ls.get(x)]
        on = ls.get("enableremotelogging")
        sysl = [e.get("text", "") for e in self.backend.get("status/logs/system", {"limit": 100}) or []]
        names = self._acl_names()
        fw = core.firewall_log(self.backend, 1000)
        self.p("Syslog logging: enabled (0 messages dropped, 0 messages rate-limited, 0 flushes, "
               "0 overruns, xml disabled, filtering disabled)")
        self.p("")
        self.p("No Active Message Discriminator.")
        self.p("")
        self.p("")
        self.p("No Inactive Message Discriminator.")
        self.p("")
        self.p("")
        self.p("    Console logging: level debugging, 0 messages logged, xml disabled,")
        self.p("                     filtering disabled")
        self.p(f"    Monitor logging: level debugging, 0 messages logged, xml disabled,")
        self.p("                     filtering disabled")
        self.p(f"    Buffer logging:  level debugging, {len(sysl) + len(fw)} messages logged, "
               f"xml disabled,")
        self.p("                    filtering disabled")
        self.p("    Exception Logging: size (4096 bytes)")
        self.p("    Count and timestamp logging messages: disabled")
        self.p("    Persistent logging: disabled")
        self.p("")
        self.p("No active filter modules.")
        self.p("")
        if on and hosts:
            self.p(f"    Trap logging: level informational, {len(sysl) + len(fw)} message lines logged")
            for h in hosts:
                self.p(f"        Logging to {h}  (udp port 514, audit disabled,")
                self.p("              link up),")
                self.p(f"              {len(sysl) + len(fw)} message lines logged, ")
                self.p("              0 message lines rate-limited, ")
                self.p("              0 message lines dropped-by-MD, ")
                self.p("              xml disabled, sequence number disabled")
                self.p("              filtering disabled")
        else:
            self.p("    Trap logging: level informational, 0 message lines logged")
        self.p("")
        self.p("Log Buffer (4096 bytes):")
        self.p("")
        rows = [(syslog_key(t), ios_syslog_line(t)) for t in sysl if t]
        rows += [(syslog_key(x["time"]), self._acl_log_line(x, names)) for x in fw]
        for _, line in sorted(rows, key=lambda r: r[0]):
            if line:
                self.p(line)

    def _acl_names(self):
        names = {}
        labels = {}
        try:
            core.rule_counters(self.backend, labels)
        except core.ApiError:
            pass
        for t, d in labels.items():
            d = re.sub(r"[^A-Za-z0-9_.-]+", "_", d).strip("_")
            if d.startswith("Default_deny_rule"):
                d = "implicit-deny"
            names[t] = d[:32] or f"rule-{t}"
        for r in self.live["rules"]:
            t = r.get("tracker")
            if not t:
                continue
            mt = TAG_RE.match(r.get("descr") or "")
            if mt:
                names[str(t)] = mt.group(2)
            else:
                d = re.sub(r"[^A-Za-z0-9_.-]+", "_", r.get("descr") or "").strip("_")
                names[str(t)] = (d or f"rule-{t}")[:32]
        return names

    @staticmethod
    def _acl_log_line(x, names):
        """A pfSense filter log entry written the way IOS logs an ACL match."""
        act = "permitted" if x["action"] == "pass" else "denied"
        lst = names.get(x["tracker"], f"rule-{x['tracker']}")
        if x["sport"]:
            return (f"{x['time']}: %SEC-6-IPACCESSLOGP: list {lst} {act} {x['proto']} "
                    f"{x['src']}({x['sport']}) -> {x['dst']}({x['dport']}), 1 packet")
        return (f"{x['time']}: %SEC-6-IPACCESSLOGP: list {lst} {act} {x['proto']} "
                f"{x['src']} -> {x['dst']}, 1 packet")

    def term_monitor(self, v, k):
        if getattr(self, "_mon", None):
            return
        stop = threading.Event()
        names = self._acl_names()
        if self.backend._use_ssh():
            self._monitor_ssh(stop, names)
            return
        seen = {e.get("text") for e in self.backend.get("status/logs/firewall", {"limit": 200}) or []}
        seen |= {e.get("text") for e in self.backend.get("status/logs/system", {"limit": 100}) or []}

        def run():
            while not stop.wait(3):
                try:
                    out = []
                    for e in self.backend.get("status/logs/system", {"limit": 50}) or []:
                        if e.get("text") not in seen:
                            seen.add(e.get("text"))
                            out.append(e.get("text"))
                    for e in self.backend.get("status/logs/firewall", {"limit": 200}) or []:
                        t = e.get("text")
                        if t not in seen:
                            seen.add(t)
                            x = core.parse_filterlog(t)
                            if x:
                                out.append(self._acl_log_line(x, names))
                    for line in out:
                        self._async_out(line)
                except Exception:  # keep monitoring through a lost connection
                    pass
        self._mon = stop
        threading.Thread(target=run, daemon=True).start()

    def _monitor_ssh(self, stop, names):
        """Stream the logs as pfSense writes them (tail -F over its own SSH session)."""
        proc = self.backend.ssh.stream("tail -F -n 0 /var/log/filter.log /var/log/system.log")

        def run():
            for raw in iter(proc.stdout.readline, b""):
                if stop.is_set():
                    break
                t = raw.decode("utf-8", "replace").rstrip("\r\n")
                if not t or t.startswith("==> "):
                    continue
                x = core.parse_filterlog(t)
                if x:
                    self._async_out(self._acl_log_line(x, names))
                elif "filterlog" not in t:
                    self._async_out(t)
        self._mon = stop
        self._mon_proc = proc
        threading.Thread(target=run, daemon=True).start()

    def term_no_monitor(self, v, k):
        if getattr(self, "_mon", None):
            self._mon.set()
            self._mon = None
        proc = getattr(self, "_mon_proc", None)
        if proc is not None:
            proc.terminate()
            self._mon_proc = None

    def clear_acl_counters(self, v, k):
        core.clear_rule_counters(self.backend)   # pf zeroes every list's counters at once

    def show_inspect_sessions(self, v, k):
        rows = self.backend.get("firewall/states", {"limit": 500}) or []
        groups = {"Established Sessions": [], "Half-open Sessions": [], "Closing Sessions": []}
        for st in rows:
            sis = sis_state(st)
            groups[{"SIS_OPEN": "Established Sessions", "SIS_OPENING": "Half-open Sessions"}
                   .get(sis, "Closing Sessions")].append((st, sis))
        for title, lst in groups.items():
            if not lst:
                continue
            self.p(title)
            for st, sis in lst:
                self.p(f" Session {int(st.get('id', 0)):08X} ({st.get('source')})=>"
                       f"({st.get('destination')}) {inspect_proto(st)} {sis}")
                if "detail" in k:
                    self.p(f"  Created {st.get('age', '00:00:00')}, Last heard "
                           f"{st.get('expires_in') or '00:00:00'}")
                    self.p(f"  Bytes sent (initiator:responder) "
                           f"[{st.get('bytes_out', st.get('bytes_total', 0))}:"
                           f"{st.get('bytes_in', 0)}]")

    def clear_inspect_session(self, v, k):
        try:
            want = int(v[0], 16)
        except ValueError:
            raise CliError("% Invalid session number")
        rows = self.backend.get("firewall/states", {"limit": 5000}) or []
        st = next((x for x in rows if int(x.get("id", -1)) == want), None)
        if st is None:
            raise CliError(f"% Session {v[0]} not found")
        src = (st.get("source") or "").rsplit(":", 1)[0]
        dst = (st.get("destination") or "").rsplit(":", 1)[0]
        core.kill_states(self.backend, src, dst)

    def show_archive(self, v, k):
        revs = self.backend.get("diagnostics/config_history/revisions") or []
        self.p("The maximum archive configurations allowed is 30.")
        self.p(f"The next archive file will be named config-history:{len(revs) + 1}")
        self.p(" Archive #  Name")
        for i, r in enumerate(revs, 1):
            self.p(f"   {i:<8} config-history:{i}" + (" <- Most Recent" if i == len(revs) else ""))

    def show_rollback_timer(self, v, k):
        if self.revert_mark is None:
            self.p("% No Rollback Confirmed Change pending")
            return
        left = max(0, int((self.revert_deadline - dt.datetime.now()).total_seconds()))
        self.p(f"Timer value: {left // 60} min {left % 60} sec")
        self.p(f"Changes made since the timer started: {len(self._since(self.revert_mark))}")

    def show_tech(self, v, k):
        for title, fn in (("show version", self.show_version), ("show running-config", self.show_run),
                          ("show ip interface brief", self.show_ip_int_brief),
                          ("show ip route", self.show_ip_route),
                          ("show access-lists", self.show_acls),
                          ("show processes", self.show_processes),
                          ("show logging", self.show_logging)):
            self.p("")
            self.p(f"------------------ {title} ------------------")
            self.p("")
            try:
                fn([], [])
            except (CliError, core.ApiError) as e:
                self.p(f"% {e}")

    def not_here(self, reason):
        def f(v, k):
            raise CliError(f"% Not available on pfSense: {reason}")
        return f

    def _acl_name(self, name):
        for n in self.cand["acls"]:
            if n.lower() == name.lower():
                return n
        return name


def main(argv=None):
    p = argparse.ArgumentParser(description="Cisco IOS-style command line for pfSense.",
                                epilog="A learning and practice tool, not a production firewall. "
                                       "Not a Cisco product.")
    core.add_common_args(p)
    args = p.parse_args(argv)
    backend = core.connect(args, "ios-pfsense")
    try:
        shell = IosShell(backend)
    except core.ApiError as e:
        raise SystemExit(f"Could not read the firewall: {e}")
    core.audit(shell.tool, backend.label, "login")
    print()
    shell.loop()


if __name__ == "__main__":
    main()
