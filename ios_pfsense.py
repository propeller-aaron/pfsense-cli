#!/usr/bin/env python3
"""
ios_pfsense.py - a Packet Tracer-style Cisco IOS command line for pfSense.

    python ios_pfsense.py --host 192.168.10.1 --insecure
    python ios_pfsense.py --mock            (built-in lab firewall, no network)

Changes are staged and only reach pfSense on `commit` (or `write memory`).
Firewall-rule and interface changes need `commit confirmed <minutes>` and roll
back by themselves unless you type `confirm` in time. See README.md.
"""
from __future__ import annotations

import argparse
import copy
import datetime as dt
import ipaddress
import re
import sys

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
    else:
        raise CliError(f"% Internal error: unknown op {k}")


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
            "routes": m["routes"], "managed": managed}


# --------------------------------------------------------------------------
# The shell
# --------------------------------------------------------------------------

class IosShell(core.ShellBase):
    tool = "ios-pfsense"
    ns_re = r"^\[(ext|std)-acl "

    def __init__(self, backend):
        super().__init__(backend)
        self.mode = "exec"
        self.cur_if = None
        self.cur_acl = None
        self.base = ios_model(self.live)
        self.cand = copy.deepcopy(self.base)
        self.trees = {
            "exec": self._exec_tree(),
            "priv": self._priv_tree(),
            "config": self._config_tree(),
            "config-if": self._if_tree(),
            "config-acl": self._acl_tree(),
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
        t = "std" if self.cand["acl_type"].get(self.cur_acl) == "standard" else "ext"
        return f"{h}(config-{t}-nacl)#"

    def root(self):
        return self.trees[self.mode]

    def preprocess(self, line):
        if self.mode.startswith("config"):
            m = re.match(r"^\s*do(\s+|$)", line)
            if m:
                return self.trees["priv"], line[m.end():]
        return self.root(), line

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
               kw("interface", "IP interface status and configuration", self.show_ip_int_brief,
                  kw("brief", "Brief summary of IP status and configuration",
                     self.show_ip_int_brief)),
               kw("route", "IP routing table", self.show_ip_route,
                  kw("connected", "Connected networks", self.show_ip_route),
                  kw("static", "Static routes", self.show_ip_route))),
            kw("interfaces", "Interface status and configuration", self.show_interfaces,
               arg("word", "Interface name", self.show_interfaces)),
            kw("version", "System hardware and software status", self.show_version),
            kw("clock", "Display the system clock", self.show_clock),
            kw("history", "Display the session command history", self.show_history),
        )
        if priv:
            s.add(
                kw("running-config", "Current operating configuration", self.show_run),
                kw("startup-config", "Contents of startup configuration", self.show_run),
                kw("pending", "Staged changes that are not committed yet", self.show_pending),
                kw("commits", "Commit history for this firewall (with rollback state)",
                   self.show_commits),
            )
        return s

    def _exec_tree(self):
        return core.Node("", "").add(
            kw("enable", "Turn on privileged commands", self.enable),
            kw("exit", "Exit from the EXEC", self.logout),
            kw("logout", "Exit from the EXEC", self.logout),
            self._show_tree(False),
        )

    def _priv_tree(self):
        return core.Node("", "").add(
            kw("configure", "Enter configuration mode", self.configure,
               kw("terminal", "Configure from the terminal", self.configure),
               kw("confirm", "Keep the last 'commit confirmed'", self.confirm_cmd)),
            kw("commit", "Apply staged changes to pfSense", self.commit_cmd,
               kw("confirmed", "Roll back automatically unless confirmed",
                  None, arg("num:1-60", "Minutes to wait for 'confirm'", self.commit_cmd))),
            kw("rollback", "Undo the last commit on this firewall", self.rollback_cmd),
            kw("write", "Write running configuration to memory", self.write_mem,
               kw("memory", "Write to NV memory", self.write_mem)),
            kw("copy", "Copy from one file to another", None,
               kw("running-config", "Copy from current system configuration", None,
                  kw("startup-config", "Copy to startup configuration", self.write_mem))),
            kw("clear", "Reset functions", None,
               kw("pending", "Discard all staged changes", self.clear_pending)),
            kw("disable", "Turn off privileged commands", self.disable),
            kw("enable", "Turn on privileged commands", lambda v, k: None),
            kw("exit", "Exit from the EXEC", self.logout),
            kw("logout", "Exit from the EXEC", self.logout),
            self._show_tree(True),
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
                   arg("num:1-199", "Access list number", self.acl_del)))
        return core.Node("", "").add(
            kw("interface", "Select an interface to configure", None,
               arg("word", "Interface name (pfSense name, id or port)", self.interface)),
            ip, acl, no,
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

    def configure(self, v, k):
        print("Enter configuration commands, one per line.  End with CNTL/Z.")
        self.mode = "config"

    def exit_cfg(self, v, k):
        if self.mode == "config":
            self.end()
        else:
            self.mode, self.cur_if, self.cur_acl = "config", None, None

    def clear_pending(self, v, k):
        n = len(self.ops)
        self.ops, self.op_lines = [], []
        self.cand = copy.deepcopy(self.base)
        self.p(f"% Discarded {n} staged change(s).")

    # -- show ---------------------------------------------------------------
    def show_version(self, v, k):
        self.refresh()
        self.p(f"pfSense Software, Version {self.live['version']}")
        self.p(f"ios-pfsense {VERSION}, managing {self.host} through the pfSense REST API "
               f"({self.backend.label})")
        self.p(f"{len(self.live['interfaces'])} interfaces, {len(self.live['rules'])} firewall rules, "
               f"{len(self.live['routes'])} static routes")

    def show_clock(self, v, k):
        self.p(dt.datetime.now().astimezone().strftime("*%H:%M:%S.000 %Z %a %b %d %Y"))

    def show_history(self, v, k):
        for h in self.reader.history[-20:]:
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
        for iid in ids:
            it = m["interfaces"][iid]
            up = it["enable"] and it["status"] == "up"
            st = "administratively down" if not it["enable"] else ("up" if up else "down")
            self.p(f"{it['name']} is {st}, line protocol is {'up' if up else 'down'}")
            self.p(f"  Hardware is {it['hwif'] or 'unknown'}"
                   + (f", address is {it['mac']}" if it["mac"] else ""))
            self.p(f"  pfSense interface id {iid}, address type {it['typev4']}")
            ip, pfx = self._iface_ip(it)
            self.p(f"  Internet address is {ip}/{pfx}" if ip and pfx else "  Internet address is not set")
            acl = m["bindings"].get(iid)
            self.p(f"  Inbound  access list is {acl or 'not set'}")
            self.p("  Outgoing access list is not set")

    def show_ip_route(self, v, k):
        self.refresh()
        only = k[-1] if k and k[-1] in ("connected", "static") else None
        self.p("Codes: C - connected, S - static")
        self.p("       (built from pfSense interface and static route settings)")
        self.p("")
        lines = []
        for it in self.live["interfaces"].values():
            ip, pfx = self._iface_ip(it)
            if ip and pfx and it["enable"]:
                net = ipaddress.IPv4Network(f"{ip}/{pfx}", strict=False)
                lines.append((net, f"C    {net} is directly connected, {it['name']}"))
        gws = self.live["gateways"]
        for r in self.live["routes"]:
            if r.get("disabled"):
                continue
            g = gws.get(r["gateway"], {})
            ifname = self.live["interfaces"].get(g.get("interface"), {}).get("name", "?")
            via = g.get("gateway") if parse_ip(g.get("gateway") or "") else r["gateway"]
            lines.append((ipaddress.IPv4Network(r["network"]),
                          f"S    {r['network']} [1/0] via {via}, {ifname}"))
        for net, l in sorted(lines, key=lambda x: (int(x[0].network_address), x[0].prefixlen)):
            if only is None or l.startswith(only[0].upper()):
                self.p(l)

    def show_acls(self, v, k):
        self.refresh()
        m = ios_model(self.live)
        want = v[0] if v else None
        for name in sorted(m["acls"], key=lambda n: (not n.isdigit(), n.zfill(10))):
            if want and name.lower() != want.lower():
                continue
            typ = m["acl_type"][name]
            self.p(f"{'Standard' if typ == 'standard' else 'Extended'} IP access list {name}")
            for seq in sorted(m["acls"][name]):
                ent = m["acls"][name][seq]
                if ent["remark"]:
                    self.p(f"    remark {ent['remark']}")
                self.p(f"    {seq} {fmt_entry(ent['action'], ent['entry'], typ == 'standard')}")
            on = [m["interfaces"][i]["name"] for i, n in m["bindings"].items() if n == name]
            self.p(f"    (applied in on {', '.join(on)}; implicit deny at the end)")
        if want:
            return
        names = {iid: it["name"] for iid, it in self.live["interfaces"].items()}
        for iid, it in self.live["interfaces"].items():
            gui = [r for r in self.live["rules"] if iid in r["interface"] and not tag_of(r)
                   and not r.get("floating")]
            if not gui:
                continue
            self.p(f"pfSense GUI rules on {it['name']} (not managed here; first match wins)")
            for r in gui:
                self.p("    " + self._fmt_gui_rule(r, names))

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
        out = ["!", f"! pfSense {self.live['version']}, read through the REST API", "!",
               f"hostname {self.host}", "!"]
        for iid, it in m["interfaces"].items():
            out.append(f"interface {it['name']}")
            out.append(f" ! pfSense {iid} on {it['hwif']}")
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
        out += ["! Rules made in the pfSense GUI are not shown here; see 'show access-lists'.",
                "!", "end"]
        text = "\n".join(out)
        self.p("Building configuration...")
        self.p("")
        self.p(f"Current configuration : {len(text)} bytes")
        self.p(text)

    def show_pending(self, v, k):
        if not self.ops:
            self.p("% No staged changes.")
            return
        self.p("Staged commands:")
        for l in self.op_lines:
            self.p("  " + l)
        self.refresh()
        try:
            cand = replay(ios_model(self.live), self.ops)
        except CliError as e:
            self.p(f"% These no longer apply to the firewall as it is now: {e.msg}")
            return
        acts = core.plan(self.live, plan_candidate(cand), self.ns_re)
        self.p("")
        self.p("pfSense changes on commit:")
        for a in acts:
            d = core.describe_action(a, self.live)
            if d:
                self.p("  " + d)
        if not acts:
            self.p("  (none: the firewall already matches)")

    def show_commits(self, v, k):
        entries = self.committer.journal()
        if not entries:
            self.p("% No commits recorded for this firewall from this computer.")
            return
        self.p(f"{'ID':<10}{'Time':<27}{'User':<12}{'Tool':<14}{'State':<16}Commands")
        for e in entries[-20:]:
            cmds = "; ".join(e["commands"])[:60]
            self.p(f"{e['id']:<10}{e['time']:<27}{e['user'][:11]:<12}{e['tool'][:13]:<14}"
                   f"{e['state']:<16}{cmds}")

    # -- commit / rollback -------------------------------------------------
    def commit_cmd(self, v, k):
        self.commit(int(v[0]) if v else None)

    def write_mem(self, v, k):
        self.p("Building configuration...")
        self.commit(None)

    def commit(self, minutes):
        if not self.ops:
            self.p("% No staged changes to commit.")
            return
        if self.committer.pending_id:
            self.p("% A commit is waiting for confirmation. Type 'configure confirm' or 'rollback' first.")
            return
        self.refresh()
        try:
            cand = replay(ios_model(self.live), self.ops)
        except CliError as e:
            self.p(f"% The firewall changed since these were staged: {e.msg}")
            self.p("% Use 'show pending' and 'clear pending', then stage them again.")
            return
        live_acls = ios_model(self.live)["acls"]
        unbound = [n for n, ents in cand["acls"].items()
                   if ents and n not in cand["bindings"].values() and n not in live_acls]
        dropped = [n for n in cand["acls"]
                   if n in live_acls and n not in cand["bindings"].values()]
        if unbound:
            self.p(f"% Access list {', '.join(unbound)} is not applied to any interface. pfSense "
                   f"rules belong to an interface, so apply it with 'ip access-group <name> in' "
                   f"under an interface, or remove it.")
            return
        actions = core.plan(self.live, plan_candidate(cand), self.ns_re)
        if not actions:
            self.p("% Nothing to change: the firewall already matches.")
            self.ops, self.op_lines = [], []
            self.base = ios_model(self.live)
            self.cand = copy.deepcopy(self.base)
            return
        if core.is_risky(actions) and not minutes:
            self.p("% These changes touch firewall rules or interfaces and could cut off access.")
            self.p("% Use 'commit confirmed <minutes>': they roll back unless you type 'configure confirm'.")
            return
        self.p(f"Changes to apply on {self.host}:")
        for a in actions:
            d = core.describe_action(a, self.live)
            if d:
                self.p("  " + d)
        for n in dropped:
            self.p(f"  ! Access list {n} is no longer applied anywhere, so it is removed from "
                   f"pfSense (pfSense keeps rules only on interfaces).")
        old = ios_model(self.live)["bindings"]
        for iid, name in cand["bindings"].items():
            if old.get(iid) != name:
                gui = [r for r in self.live["rules"] if iid in r["interface"] and not tag_of(r)
                       and not r.get("floating")]
                if gui:
                    self.p(f"  ! {len(gui)} pfSense GUI rule(s) on {cand['interfaces'][iid]['name']} "
                           f"will sit below the implicit deny of {name} and stop matching.")
        if not ask("Proceed with commit? [confirm]"):
            self.p("% Commit cancelled. Changes are still staged.")
            return
        if self.committer.commit(actions, self.op_lines, confirm_minutes=minutes):
            self.ops, self.op_lines = [], []
            self.refresh()
            self.base = ios_model(self.live)
            self.cand = copy.deepcopy(self.base)
            self.p("[OK]")
            if minutes:
                self.p(f"% Type 'configure confirm' within {minutes} minute(s) to keep these changes, "
                       f"or they will be rolled back.")

    def confirm_cmd(self, v, k):
        if self.committer.confirm():
            self.p("% Commit confirmed.")
        else:
            self.p("% No commit is waiting for confirmation.")

    def rollback_cmd(self, v, k):
        e = self.committer.last_entry()
        if not e:
            self.p("% Nothing to roll back.")
            return
        self.p(f"Last commit {e['id']} by {e['user']} at {e['time']}:")
        for c in e["commands"]:
            self.p("  " + c)
        if not ask("Undo it? [confirm]"):
            return
        self.committer.rollback(e["id"])
        self.refresh()
        self.base = ios_model(self.live)
        self.cand = replay(self.base, self.ops) if self.ops else copy.deepcopy(self.base)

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
        self.p(f"% The pfSense rules for {name} on this interface will be removed on commit.")
        self.stage({"kind": "unbind", "iface": self.cur_if, "name": name},
                   f"no ip access-group {name} in")

    def _acl_name(self, name):
        for n in self.cand["acls"]:
            if n.lower() == name.lower():
                return n
        return name


def main(argv=None):
    p = argparse.ArgumentParser(description="Cisco IOS-style command line for pfSense.")
    core.add_common_args(p)
    args = p.parse_args(argv)
    backend = core.connect(args, "ios-pfsense")
    try:
        shell = IosShell(backend)
    except core.ApiError as e:
        raise SystemExit(f"Could not read the firewall: {e}")
    core.audit(shell.tool, backend.label, "login")
    print(f"ios-pfsense {VERSION}: Cisco IOS-style CLI for pfSense "
          f"({shell.host}, pfSense {shell.live['version']}, {backend.label})")
    print("Changes are staged. 'commit' applies them; rule and interface changes need "
          "'commit confirmed <minutes>' then 'configure confirm'.")
    print()
    shell.loop()


if __name__ == "__main__":
    main()
