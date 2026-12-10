"""
pfsense_core: shared engine for the vendor-style pfSense command lines
(ios_pfsense.py and panos_pfsense.py).

It provides:
  - LineReader: a key-by-key line editor with ?, Tab, history and arrows
    (Windows console and POSIX terminals), falling back to plain lines when
    input is piped.
  - A command tree (Node) with keyword abbreviation, ? help and Tab completion.
  - RestAPI (pfSense-pkg-RESTAPI v2) and MockAPI (an in-memory lab firewall).
  - Backend: reads pfSense state and runs reversible actions.
  - plan(): turns "live" and "candidate" state into actions.
  - Committer: commit, commit-confirmed with automatic rollback, rollback of the
    last commit, a per-firewall journal and an audit log.
  - ShellBase: the read-eval loop shared by both front ends.

Only the standard library is needed, plus `requests` for a real firewall.
"""
from __future__ import annotations

import copy
import datetime as dt
import getpass
import ipaddress
import json
import os
import re
import sys
import threading
import uuid

STATE_DIR = os.path.join(os.path.expanduser("~"), ".pfsense-cli")


# --------------------------------------------------------------------------
# Errors and small helpers
# --------------------------------------------------------------------------

class CliError(Exception):
    """A command was rejected. pos is the index of the offending token."""

    def __init__(self, msg, pos=None):
        super().__init__(msg)
        self.msg = msg
        self.pos = pos


class ApiError(Exception):
    pass


def parse_ip(text):
    if text is None or text.count(".") != 3:
        return None
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return None


def mask_to_prefix(mask):
    n = int(ipaddress.IPv4Address(mask))
    inv = (~n) & 0xFFFFFFFF
    if inv & (inv + 1):
        raise ValueError("non-contiguous mask")
    return bin(n).count("1")


def wildcard_to_prefix(wc):
    n = int(ipaddress.IPv4Address(wc))
    if n & (n + 1):
        raise ValueError("non-contiguous wildcard")
    return 32 - bin(n).count("1")


def prefix_to_mask(prefix):
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)


def prefix_to_wildcard(prefix):
    return str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").hostmask)


def parse_cidr(text):
    """'10.0.0.0/8' -> '10.0.0.0/8' (host bits must be zero), else None."""
    if not text or "/" not in text:
        return None
    try:
        return str(ipaddress.IPv4Network(text, strict=True))
    except ValueError:
        return None


def contains(ip, prefix_ip, prefix):
    try:
        net = ipaddress.IPv4Network(f"{prefix_ip}/{prefix}", strict=False)
        return ipaddress.IPv4Address(ip) in net
    except ValueError:
        return False


def _prefix(v):
    """'24', 24 or '255.255.255.0' -> 24; anything else -> None."""
    if v is None or v == "":
        return None
    if str(v).isdigit():
        return int(v)
    if parse_ip(str(v)):
        try:
            return mask_to_prefix(str(v))
        except ValueError:
            return None
    return None


def now_iso():
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def tag_of(rule):
    """'[acl WEB 10] text' -> '[acl WEB 10]'."""
    d = rule.get("descr") or ""
    if d.startswith("[") and "]" in d:
        return d[: d.index("]") + 1]
    return None


def iface_list(rule):
    v = rule.get("interface")
    if v is None:
        return []
    if isinstance(v, str):
        return [x for x in v.split(",") if x]
    return list(v)


RULE_FIELDS = ("type", "protocol", "source", "source_port", "destination",
               "destination_port", "log", "descr", "disabled")


def canon_rule(rule):
    """Comparable form of a pfSense rule (only the fields these tools set)."""
    proto = rule.get("protocol")
    return (
        rule.get("type") or "pass",
        None if proto in (None, "", "any") else proto,
        rule.get("source") or "any",
        rule.get("source_port") or None,
        rule.get("destination") or "any",
        rule.get("destination_port") or None,
        bool(rule.get("log")),
        rule.get("descr") or "",
        bool(rule.get("disabled")),
    )


def rule_body(rule):
    out = {k: rule.get(k) for k in RULE_FIELDS}
    if out["protocol"] in ("", "any"):
        out["protocol"] = None
    out["log"] = bool(out["log"])
    out["disabled"] = bool(out["disabled"])
    return out


# --------------------------------------------------------------------------
# Line editor
# --------------------------------------------------------------------------

class IdleTimeout(Exception):
    pass


class LineReader:
    """Reads one command line. ? shows help at once, Tab completes."""

    def __init__(self):
        self.tty = sys.stdin.isatty() and sys.stdout.isatty()
        self.history = []
        self.history_size = 20
        self.idle_timeout = 0  # seconds; 0 = never
        if self.tty and os.name == "nt":
            os.system("")  # turn on ANSI escape handling in the Windows console

    # -- keys ---------------------------------------------------------------
    def _wait(self, timeout):
        """Wait for a key for up to timeout seconds (0 = forever)."""
        if not timeout:
            return True
        import time
        end = time.monotonic() + timeout
        if os.name == "nt":
            import msvcrt
            while time.monotonic() < end:
                if msvcrt.kbhit():
                    return True
                time.sleep(0.05)
            return False
        import select
        r, _, _ = select.select([sys.stdin], [], [], max(0, end - time.monotonic()))
        return bool(r)

    def _getkey(self, timeout=0):
        if not self._wait(timeout):
            raise IdleTimeout()
        if os.name == "nt":
            import msvcrt
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                code = msvcrt.getwch()
                return {"H": "up", "P": "down", "K": "left", "M": "right",
                        "G": "home", "O": "end", "S": "del"}.get(code, "")
            return ch
        import termios
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
        new = termios.tcgetattr(fd)
        new[0] &= ~(termios.IXON | termios.ICRNL)
        new[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
        new[6][termios.VMIN] = 1
        new[6][termios.VTIME] = 0
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, new)
            ch = os.read(fd, 1).decode(errors="ignore")
            if ch == "\x1b":
                seq = os.read(fd, 2).decode(errors="ignore")
                if seq in ("[A", "[B", "[C", "[D", "[H", "[F", "OH", "OF"):
                    return {"[A": "up", "[B": "down", "[C": "right", "[D": "left",
                            "[H": "home", "[F": "end", "OH": "home", "OF": "end"}[seq]
                if seq == "[3":
                    os.read(fd, 1)
                    return "del"
                return ""
            return ch
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)

    @staticmethod
    def _redraw(prompt, buf, pos):
        sys.stdout.write("\r" + prompt + buf + "\x1b[K")
        back = len(buf) - pos
        if back:
            sys.stdout.write(f"\x1b[{back}D")
        sys.stdout.flush()

    # -- public -------------------------------------------------------------
    def read(self, prompt, on_help, on_complete):
        """Return the line, None (help was shown), '\\x03' (Ctrl-C) or
        '\\x1a' (Ctrl-Z). Raise EOFError at end of piped input."""
        if not self.tty:
            line = sys.stdin.readline()
            if line == "":
                raise EOFError
            line = line.rstrip("\r\n")
            print(prompt + line)
            if line.strip() and not line.endswith("?"):
                self.history.append(line)
                del self.history[:-max(self.history_size, 1)]
            if line.endswith("?"):
                on_help(line[:-1])
                return None
            return line

        buf, pos, hidx = "", 0, len(self.history)
        sys.stdout.write(prompt)
        sys.stdout.flush()
        while True:
            k = self._getkey(self.idle_timeout)
            if k in ("\r", "\n"):
                sys.stdout.write("\n")
                sys.stdout.flush()
                if buf.strip():
                    self.history.append(buf)
                    del self.history[:-max(self.history_size, 1)]
                return buf
            if k == "?":
                sys.stdout.write("?\n")
                on_help(buf[:pos])
                self._redraw(prompt, buf, pos)
            elif k == "\t":
                new = on_complete(buf[:pos])
                if new is not None:
                    buf, pos = new + buf[pos:], len(new)
                self._redraw(prompt, buf, pos)
            elif k in ("\x08", "\x7f"):
                if pos:
                    buf, pos = buf[: pos - 1] + buf[pos:], pos - 1
                    self._redraw(prompt, buf, pos)
            elif k == "del":
                buf = buf[:pos] + buf[pos + 1:]
                self._redraw(prompt, buf, pos)
            elif k == "\x03":
                sys.stdout.write("^C\n")
                return "\x03"
            elif k == "\x1a":
                sys.stdout.write("^Z\n")
                return "\x1a"
            elif k in ("left", "\x02"):
                pos = max(0, pos - 1)
                self._redraw(prompt, buf, pos)
            elif k in ("right", "\x06"):
                pos = min(len(buf), pos + 1)
                self._redraw(prompt, buf, pos)
            elif k in ("home", "\x01"):
                pos = 0
                self._redraw(prompt, buf, pos)
            elif k in ("end", "\x05"):
                pos = len(buf)
                self._redraw(prompt, buf, pos)
            elif k == "\x15":  # Ctrl-U
                buf, pos = "", 0
                self._redraw(prompt, buf, pos)
            elif k in ("up", "\x10"):
                if hidx > 0:
                    hidx -= 1
                    buf = self.history[hidx]
                    pos = len(buf)
                    self._redraw(prompt, buf, pos)
            elif k in ("down", "\x0e"):
                if hidx < len(self.history):
                    hidx += 1
                    buf = self.history[hidx] if hidx < len(self.history) else ""
                    pos = len(buf)
                    self._redraw(prompt, buf, pos)
            elif len(k) == 1 and k.isprintable():
                buf, pos = buf[:pos] + k + buf[pos:], pos + 1
                self._redraw(prompt, buf, pos)


def ask(question, default="y"):
    """A yes/no prompt that works with piped input too."""
    sys.stdout.write(question)
    sys.stdout.flush()
    line = sys.stdin.readline()
    if line == "":
        print()
        return False
    ans = line.strip().lower()
    if not sys.stdin.isatty():
        print(ans)
    if ans == "":
        ans = default
    return ans in ("y", "yes", "confirm")


# --------------------------------------------------------------------------
# Command tree
# --------------------------------------------------------------------------

class Node:
    """kind 'kw' matches a keyword (abbreviations allowed); kind 'arg' matches
    a value of type ptype. A node with `custom` hands the rest of the line to
    an object with options(tokens, partial) and parse(tokens, base)."""

    def __init__(self, word, help="", kind="kw", func=None, children=(),
                 ptype=None, custom=None, hidden=False):
        self.word = word
        self.help = help
        self.kind = kind
        self.func = func
        self.children = list(children)
        self.ptype = ptype
        self.custom = custom
        self.hidden = hidden

    def add(self, *children):
        self.children.extend(children)
        return self


def kw(word, help, func=None, *children, hidden=False):
    return Node(word, help, "kw", func, children, hidden=hidden)


def arg(ptype, help, func=None, *children, display=None):
    return Node(display or ptype_display(ptype), help, "arg", func, children, ptype=ptype)


def custom(word, help, obj, func):
    return Node(word, help, "arg", func, (), ptype="custom", custom=obj)


def ptype_display(ptype):
    if ptype in ("ip", "mask", "wildcard"):
        return "A.B.C.D"
    if ptype == "cidr":
        return "A.B.C.D/N"
    if ptype == "word":
        return "WORD"
    if ptype == "line":
        return "LINE"
    if ptype.startswith("num:"):
        lo, hi = ptype[4:].split("-")
        return f"<{lo}-{hi}>"
    return ptype.upper()


def arg_ok(ptype, tok):
    if ptype in ("ip", "mask", "wildcard"):
        return parse_ip(tok) is not None
    if ptype == "cidr":
        return parse_cidr(tok) is not None
    if ptype in ("word", "line"):
        return True
    if ptype.startswith("num:"):
        lo, hi = (int(x) for x in ptype[4:].split("-"))
        return tok.isdigit() and lo <= int(tok) <= hi
    return False


def match_keyword(tok, words):
    """Exact match wins, then a unique prefix. Returns the word or raises."""
    low = tok.lower()
    if low in words:
        return low
    hits = [w for w in words if w.startswith(low)]
    if len(hits) == 1:
        return hits[0]
    if len(hits) > 1:
        raise CliError("ambiguous")
    return None


class Walk:
    def __init__(self, node, vals, kws, rest, rest_index):
        self.node, self.vals, self.kws = node, vals, kws
        self.rest, self.rest_index = rest, rest_index


def walk(root, tokens):
    node, vals, kws = root, [], []
    i = 0
    while i < len(tokens):
        if node.custom is not None:
            return Walk(node, vals, kws, tokens[i:], i)
        tok = tokens[i]
        kwmap = {c.word: c for c in node.children if c.kind == "kw"}
        try:
            w = match_keyword(tok, kwmap)
        except CliError:
            raise CliError("ambiguous", i)
        if w is not None:
            node = kwmap[w]
            kws.append(w)
            i += 1
            continue
        child = None
        for c in node.children:
            if c.kind == "arg" and (c.ptype == "custom" or arg_ok(c.ptype, tok)):
                child = c
                break
        if child is None:
            raise CliError("invalid", i)
        if child.ptype == "custom":
            return Walk(child, vals, kws, tokens[i:], i)
        if child.ptype == "line":
            vals.append(" ".join(tokens[i:]))
            return Walk(child, vals, kws, [], len(tokens))
        vals.append(tok)
        node = child
        i += 1
    return Walk(node, vals, kws, [], i)


def node_options(node, partial):
    """List of (word, help) for ? help. partial=None means 'after a space'."""
    if node.custom is not None:
        return node.custom.options([], partial)
    out = []
    if node.kind == "arg" and node.ptype == "line" and partial is None:
        return [("<cr>", "")] if node.func else []
    for c in node.children:
        if c.hidden:
            continue
        if c.custom is not None:
            out.extend(o for o in c.custom.options([], partial) if o[0] not in ("<cr>", "<Enter>"))
            continue
        if partial is None:
            out.append((c.word, c.help))
        elif c.kind == "kw" and c.word.startswith(partial.lower()):
            out.append((c.word, c.help))
    if partial is None:
        args = [o for o in out if o[0] not in {c.word for c in node.children if c.kind == "kw"}]
        kws_ = sorted(o for o in out if o not in args)
        out = args + kws_
        if node.func:
            out.append(("<cr>", ""))
    else:
        out.sort()
    return out


def split_tokens(line):
    return [(m.group(), m.start()) for m in re.finditer(r"\S+", line)]


# --------------------------------------------------------------------------
# pfSense REST API (v2) and the mock
# --------------------------------------------------------------------------

class RestAPI:
    """pfSense-pkg-RESTAPI v2. Auth with an API key (X-API-Key)."""

    def __init__(self, host, key, verify=True, timeout=20):
        import requests
        self.requests = requests
        self.base = f"https://{host}/api/v2/"
        self.s = requests.Session()
        self.s.headers.update({"X-API-Key": key, "Accept": "application/json"})
        self.s.verify = verify
        self.timeout = timeout
        if verify is False:
            try:
                import urllib3
                urllib3.disable_warnings()
            except Exception:
                pass

    def call(self, method, path, params=None, body=None, timeout=None):
        try:
            r = self.s.request(method, self.base + path, params=params,
                               json=body, timeout=timeout or self.timeout)
        except self.requests.RequestException as e:
            raise ApiError(f"{method} {path}: {e}")
        try:
            j = r.json()
        except ValueError:
            raise ApiError(f"{method} {path}: HTTP {r.status_code}, reply was not JSON")
        code = j.get("code", r.status_code) if isinstance(j, dict) else r.status_code
        if r.status_code >= 400 or (isinstance(code, int) and code >= 400):
            msg = j.get("message") if isinstance(j, dict) else None
            raise ApiError(f"{method} {path}: {msg or 'HTTP %s' % r.status_code}")
        return j.get("data") if isinstance(j, dict) else j


MOCK_SEED = {
    "hostname": {"hostname": "lab-fw", "domain": "lab.local"},
    "version": {"version": "26.07-RELEASE", "base": "26.07", "patch": "0",
                "buildtime": "mock"},
    "interfaces": [
        {"id": "wan", "if": "mvneta0", "descr": "WAN", "enable": True,
         "typev4": "static", "ipaddr": "203.0.113.2", "subnet": 29},
        {"id": "lan", "if": "mvneta1", "descr": "LAN", "enable": True,
         "typev4": "static", "ipaddr": "192.168.10.1", "subnet": 24},
        {"id": "opt1", "if": "mvneta1.20", "descr": "SERVERS", "enable": True,
         "typev4": "static", "ipaddr": "192.168.20.1", "subnet": 26},
        {"id": "opt2", "if": "tun_wg0", "descr": "TUNNEL", "enable": True,
         "typev4": "static", "ipaddr": "10.99.0.1", "subnet": 24},
        {"id": "opt3", "if": "mvneta1.4084", "descr": "WAN2", "enable": True,
         "typev4": "dhcp", "ipaddr": "dhcp", "subnet": None},
    ],
    "status": [
        {"name": "wan", "descr": "WAN", "hwif": "mvneta0", "status": "up",
         "ipaddr": "203.0.113.2", "subnet": "29", "macaddr": "02:00:00:00:00:01"},
        {"name": "lan", "descr": "LAN", "hwif": "mvneta1", "status": "up",
         "ipaddr": "192.168.10.1", "subnet": "24", "macaddr": "02:00:00:00:00:02"},
        {"name": "opt1", "descr": "SERVERS", "hwif": "mvneta1.20", "status": "up",
         "ipaddr": "192.168.20.1", "subnet": "26", "macaddr": "02:00:00:00:00:02"},
        {"name": "opt2", "descr": "TUNNEL", "hwif": "tun_wg0", "status": "up",
         "ipaddr": "10.99.0.1", "subnet": "24", "macaddr": ""},
        {"name": "opt3", "descr": "WAN2", "hwif": "mvneta1.4084", "status": "no carrier",
         "ipaddr": "", "subnet": "", "macaddr": "02:00:00:00:00:02"},
    ],
    "gateways": [
        {"name": "WANGW", "interface": "wan", "ipprotocol": "inet",
         "gateway": "203.0.113.1", "descr": "Fiber"},
        {"name": "TUNNEL_GW", "interface": "opt2", "ipprotocol": "inet",
         "gateway": "10.99.0.2", "descr": "WireGuard peer"},
        {"name": "WAN2_DHCP", "interface": "opt3", "ipprotocol": "inet",
         "gateway": "dynamic", "descr": "4G backup"},
    ],
    "routes": [
        {"network": "172.16.50.0/24", "gateway": "TUNNEL_GW", "descr": "Route to branch office",
         "disabled": False},
    ],
    "rules": [
        {"type": "pass", "interface": ["wan"], "ipprotocol": "inet", "protocol": "tcp",
         "source": "any", "source_port": None, "destination": "203.0.113.3",
         "destination_port": "443", "descr": "Allow HTTPS to web server", "log": False,
         "disabled": False, "tracker": "1000000001"},
        {"type": "pass", "interface": ["lan"], "ipprotocol": "inet", "protocol": None,
         "source": "lan", "source_port": None, "destination": "any",
         "destination_port": None, "descr": "Default allow LAN to any rule",
         "log": False, "disabled": False, "tracker": "1000000002"},
        {"type": "pass", "interface": ["opt1"], "ipprotocol": "inet", "protocol": None,
         "source": "opt1", "source_port": None, "destination": "any",
         "destination_port": None, "descr": "Allow SERVERS to any", "log": False,
         "disabled": False, "tracker": "1000000003"},
        {"type": "pass", "interface": ["opt2"], "ipprotocol": "inet", "protocol": None,
         "source": "any", "source_port": None, "destination": "any",
         "destination_port": None, "descr": "Allow tunnel", "log": False,
         "disabled": False, "tracker": "1000000004"},
    ],
    "aliases": [
        {"name": "ADMIN_HOSTS", "type": "host", "address": ["192.168.10.50", "192.168.10.51"],
         "descr": "IT admin PCs"},
        {"name": "WEB_PORTS", "type": "port", "address": ["80", "443"], "descr": "Web"},
    ],
}


MOCK_EXTRA = {
    "dns": {"dnsallowoverride": False, "dnslocalhost": None, "dnsserver": ["1.1.1.1", "9.9.9.9"]},
    "timezone": {"timezone": "America/Denver"},
    "logsettings": {"enableremotelogging": False, "remoteserver": None, "remoteserver2": None,
                    "remoteserver3": None, "logall": None},
    "ntp": [{"timeserver": "0.pool.ntp.org", "type": "pool", "prefer": False, "noselect": False}],
    "system": {"platform": "Mock appliance", "serial": "MOCK0001", "uptime": "3 Days 04 Hours",
               "cpu_model": "Mock CPU @ 2.0GHz", "cpu_count": 4, "cpu_usage": 3.5,
               "cpu_load_avg": [0.12, 0.10, 0.08], "mem_usage": 31, "swap_usage": 0,
               "disk_usage": 12, "temp_c": 41.0},
    "services": [{"name": "unbound", "description": "DNS Resolver", "enabled": True, "status": True},
                 {"name": "ntpd", "description": "NTP clock sync", "enabled": True, "status": True},
                 {"name": "sshd", "description": "Secure Shell Daemon", "enabled": True,
                  "status": True}],
    "arp": [{"ip_address": "192.168.10.50", "mac_address": "02:00:00:00:10:50", "interface": "LAN",
             "expires": "Expires in 1100 seconds", "permanent": False, "hostname": "admin1"},
            {"ip_address": "192.168.10.1", "mac_address": "02:00:00:00:00:02", "interface": "LAN",
             "expires": "Permanent", "permanent": True, "hostname": "?"}],
    "revisions": [{"time": 1796900000, "description": "admin@192.168.10.50: Saved rule",
                   "version": "24.6", "filesize": 16000}],
    "natmode": {"mode": "automatic"},
    "port_forwards": [], "outbound_nat": [], "host_overrides": [], "dhcp_static": [],
    "dhcp_servers": [{"id": "lan", "interface": "lan", "enable": True,
                      "range_from": "192.168.10.100", "range_to": "192.168.10.199",
                      "gateway": None, "dnsserver": None, "domain": None,
                      "defaultleasetime": 7200}],
    "leases": [{"ip": "192.168.10.101", "mac": "02:00:00:00:10:01", "hostname": "laptop1",
                "starts": "2026/12/10 08:00:00", "ends": "2026/12/10 10:00:00",
                "active_status": "active", "online_status": "active/online"}],
    "states": [{"interface": "mvneta1", "protocol": "tcp", "direction": "in",
                "source": "192.168.10.50:50123", "destination": "192.168.20.40:443",
                "state": "ESTABLISHED:ESTABLISHED", "age": "00:01:10", "bytes_total": 52000}],
    "carp": {"enable": False, "maintenance_mode": False},
    "fwlog": ["Dec 10 09:10:00 lab-fw filterlog[1]: 5,,,1000000001,mvneta0,match,pass,in,4,0x0,,"
              "64,1,0,DF,6,tcp,60,198.51.100.7,203.0.113.3,40000,443,0",
              "Dec 10 09:11:00 lab-fw filterlog[1]: 9,,,1000000103,mvneta0,match,block,in,4,0x0,,"
              "64,1,0,DF,6,tcp,60,198.51.100.66,203.0.113.3,51515,22,0"],
    "syslog": ["Dec 10 09:00:01 lab-fw sshd[100]: Accepted publickey for admin",
               "Dec 10 09:05:12 lab-fw check_reload_status[519]: Reloading filter"],
}


class MockAPI:
    """An in-memory firewall that answers the same paths as RestAPI.
    With state_file, changes survive between runs (for testing rollback)."""

    def __init__(self, state_file=None, honor_placement=True):
        self.state_file = state_file
        self.honor_placement = honor_placement
        if state_file and os.path.exists(state_file):
            with open(state_file, encoding="utf-8") as f:
                self.db = json.load(f)
        else:
            self.db = copy.deepcopy(MOCK_SEED)
        for k, v in MOCK_EXTRA.items():
            self.db.setdefault(k, copy.deepcopy(v))
        self.applied = []
        self.rebooted = False
        self._tracker = 2000000000

    def _save(self):
        if self.state_file:
            with open(self.state_file, "w", encoding="utf-8") as f:
                json.dump(self.db, f, indent=1)

    @staticmethod
    def _with_ids(items):
        return [dict(x, id=i) for i, x in enumerate(items)]

    def call(self, method, path, params=None, body=None, timeout=None):
        db = self.db
        body = copy.deepcopy(body) if body else {}
        params = params or {}
        lists = {"firewall/nat/port_forward": "port_forwards",
                 "firewall/nat/outbound/mapping": "outbound_nat",
                 "services/dns_resolver/host_override": "host_overrides",
                 "services/dhcp_server/static_mapping": "dhcp_static",
                 "services/dhcp_server": "dhcp_servers"}
        if path in lists and method in ("POST", "PATCH", "DELETE"):
            items = db[lists[path]]
            if method == "POST":
                body.pop("id", None)
                items.append(body)
                self._save()
                return body
            ident = body.get("id") if method == "PATCH" else params.get("id")
            hit = None
            for i, x in enumerate(items):
                if x.get("id", i) == ident or str(i) == str(ident):
                    hit = i
                    break
            if hit is None:
                raise ApiError(f"{method} {path}: no object with id {ident} (mock)")
            if method == "DELETE":
                gone = items.pop(hit)
                self._save()
                return gone
            for k2, v2 in body.items():
                if k2 not in ("id", "parent_id"):
                    items[hit][k2] = v2
            self._save()
            return items[hit]
        if method == "PATCH" and path == "firewall/alias":
            for i, x in enumerate(db["aliases"]):
                if i == body.get("id"):
                    x.update({k2: v2 for k2, v2 in body.items() if k2 != "id"})
                    self._save()
                    return x
            raise ApiError("PATCH firewall/alias: no such alias (mock)")
        if method == "DELETE" and path == "firewall/state":
            db["states"].pop(int(params.get("id", -1)))
            self._save()
            return {}
        singles = {"system/dns": "dns", "system/timezone": "timezone",
                   "firewall/nat/outbound/mode": "natmode",
                   "status/logs/settings": "logsettings", "system/hostname": "hostname"}
        if method == "PATCH" and path in singles:
            db[singles[path]].update(body)
            self._save()
            return db[singles[path]]
        if path == "services/ntp/time_server":
            if method == "POST":
                db["ntp"].append(body)
                self._save()
                return body
            if method == "DELETE":
                gone = db["ntp"].pop(int(params.get("id", -1)))
                self._save()
                return gone
        if method == "POST" and path == "diagnostics/ping":
            ok = not str(body.get("host", "")).startswith("192.0.2.")
            n = int(body.get("count") or 3)
            lines = [f"PING {body['host']} ({body['host']}): 56 data bytes"]
            if ok:
                lines += [f"64 bytes from {body['host']}: icmp_seq={i} ttl=64 time=0.{5 + i} ms"
                          for i in range(n)]
            lines += ["", f"--- {body['host']} ping statistics ---",
                      f"{n} packets transmitted, {n if ok else 0} packets received, "
                      f"{'0.0' if ok else '100.0'}% packet loss"]
            if ok:
                lines.append("round-trip min/avg/max/stddev = 0.500/0.600/0.700/0.080 ms")
            return {"output": "\n".join(lines), "result_code": 0 if ok else 2}
        if method == "POST" and path == "diagnostics/command_prompt":
            cmd = body.get("command", "")
            if cmd.startswith("traceroute"):
                dest = cmd.split()[-1]
                out = (f"traceroute to {dest} ({dest}), 15 hops max, 40 byte packets\n"
                       f" 1  203.0.113.1  0.512 ms  0.433 ms  0.401 ms\n"
                       f" 2  {dest}  1.201 ms  1.115 ms  1.090 ms")
            elif cmd.startswith("pfctl -k"):
                hosts = re.findall(r"-k (\S+)", cmd)
                before = len(db["states"])
                def hit(st):
                    s_ip = st["source"].split(":")[0]
                    d_ip = st["destination"].split(":")[0]
                    if len(hosts) == 1:
                        return s_ip == hosts[0]
                    return (hosts[0] == "0.0.0.0/0" or s_ip == hosts[0]) and d_ip == hosts[1]
                db["states"] = [st for st in db["states"] if not hit(st)]
                self._save()
                out = f"killed {before - len(db['states'])} states from 1 sources and 0 destinations"
            elif cmd == "pfctl -vvsr":
                lines = ['@0 block drop in log inet all label "Default deny rule IPv4" '
                         'ridentifier 1000000103',
                         "  [ Evaluations: 99  Packets: 3  Bytes: 0  States: 0 ]"]
                for i, r in enumerate(db["rules"], 1):
                    lines.append(f"@{i} {r.get('type', 'pass')} quick label "
                                 f"\"descr={r.get('descr') or ''}\" ridentifier {r.get('tracker')}")
                    n = db.setdefault("counters", {}).get(str(r.get("tracker")), 7 * i)
                    lines.append(f"  [ Evaluations: 99  Packets: {n}  Bytes: 0  States: 0 ]")
                out = "\n".join(lines)
            elif cmd == "pfctl -z":
                db["counters"] = {str(r.get("tracker")): 0 for r in db["rules"]}
                self._save()
                out = "pf: counters zeroed"
            elif cmd == "pfctl -F states":
                n = len(db["states"])
                db["states"] = []
                self._save()
                out = f"{n} states cleared"
            elif cmd == "pfctl -si":
                out = ("Status: Enabled for 3 days 04:00:00           Debug: Urgent\n\n"
                       "State Table                          Total             Rate\n"
                       f"  current entries                        {len(db['states'])}\n"
                       "  searches                          184220            0.7/s\n"
                       "  inserts                             4120            0.0/s\n"
                       "  removals                            4119            0.0/s\n"
                       "Counters\n"
                       "  match                              12001            0.0/s\n"
                       "  state-mismatch                        14            0.0/s\n")
            elif cmd.startswith("date "):
                out = dt.datetime.now().strftime(cmd.split('"')[1].lstrip("+").replace("%Z", "MST"))
            elif cmd == "sysctl -n hw.physmem":
                out = "8455716864"
            elif cmd == "df -h":
                out = ("Filesystem      Size    Used   Avail Capacity  Mounted on\n"
                       "/dev/ufsid/1     27G    3.1G     22G    12%    /\n"
                       "devfs           1.0K      0B    1.0K     0%    /dev")
            elif cmd.startswith("ps "):
                out = ("  PID USER     VSZ   RSS %CPU     TIME COMMAND\n"
                       "    1 root   11800  1104  0.0  0:00.02 init\n"
                       "  512 root   24660  8120  1.2  2:11.40 pf\n"
                       "  640 root   21008  9800  0.4  0:42.15 sshd\n"
                       "  700 unbound 61228 30120 0.8  1:03.99 unbound")
            elif cmd == "ndp -an":
                out = ("Neighbor                             Linklayer Address  Netif Expire    S Flags\n"
                       "fe80::1%mvneta1                      02:00:00:00:00:02  mvneta1 permanent R")
            elif cmd.startswith("ntpq"):
                out = ("     remote           refid      st t when poll reach   delay   offset  jitter\n"
                       "==============================================================================\n"
                       " 0.pool.ntp.org  .POOL.          16 p    -   64    0    0.000   +0.000   0.000\n"
                       "*192.0.2.123     .GPS.            1 u   33   64  377   12.110   -0.215   0.310")
            else:
                raise ApiError(f"POST diagnostics/command_prompt: the mock does not run '{cmd}'")
            return {"output": out, "result_code": 0}
        if method == "POST" and path == "diagnostics/reboot":
            self.rebooted = True
            return {}
        if method == "GET":
            table = {
                "system/dns": lambda: db["dns"],
                "system/timezone": lambda: db["timezone"],
                "status/logs/settings": lambda: db["logsettings"],
                "services/ntp/time_servers": lambda: self._with_ids(db["ntp"]),
                "status/system": lambda: db["system"],
                "status/services": lambda: self._with_ids(db["services"]),
                "diagnostics/arp_table": lambda: self._with_ids(db["arp"]),
                "diagnostics/config_history/revisions": lambda: self._with_ids(db["revisions"]),
                "services/dns_resolver/host_overrides": lambda: self._with_ids(db["host_overrides"]),
                "firewall/nat/outbound/mode": lambda: db["natmode"],
                "firewall/nat/port_forwards": lambda: self._with_ids(db["port_forwards"]),
                "firewall/nat/outbound/mappings": lambda: self._with_ids(db["outbound_nat"]),
                "services/dhcp_server/static_mappings": lambda: self._with_ids(db["dhcp_static"]),
                "services/dhcp_servers": lambda: copy.deepcopy(db["dhcp_servers"]),
                "status/dhcp_server/leases": lambda: self._with_ids(db["leases"]),
                "firewall/states": lambda: self._with_ids(db["states"]),
                "firewall/states/size": lambda: {"maximumstates": 100000,
                                                 "currentstates": len(db["states"])},
                "status/carp": lambda: db["carp"],
                "status/ipsec/sas": lambda: [],
                "status/logs/firewall": lambda: [{"id": i, "text": t}
                                                 for i, t in enumerate(db["fwlog"])],
                "status/logs/system": lambda: [{"id": i, "text": t}
                                               for i, t in enumerate(db["syslog"])],
                "system/hostname": lambda: db["hostname"],
                "system/version": lambda: db["version"],
                "interfaces": lambda: copy.deepcopy(db["interfaces"]),
                "status/interfaces": lambda: copy.deepcopy(db["status"]),
                "routing/gateways": lambda: self._with_ids(db["gateways"]),
                "routing/static_routes": lambda: self._with_ids(db["routes"]),
                "firewall/rules": lambda: self._with_ids(db["rules"]),
                "firewall/aliases": lambda: self._with_ids(db["aliases"]),
            }
            if path not in table:
                raise ApiError(f"GET {path}: 404 (mock)")
            return table[path]()
        if path.endswith("/apply") and method == "POST":
            self.applied.append(path)
            return {}
        if path == "interface" and method == "PATCH":
            for it in db["interfaces"]:
                if it["id"] == body.get("id"):
                    for k, v in body.items():
                        if k != "id":
                            it[k] = v
                    for st in db["status"]:
                        if st["name"] == it["id"]:
                            st["status"] = "up" if it["enable"] else "down"
                            if it["typev4"] == "static":
                                st["ipaddr"], st["subnet"] = it["ipaddr"], str(it["subnet"])
                    self._save()
                    return it
            raise ApiError("PATCH interface: no such interface (mock)")
        tables = {"routing/gateway": "gateways", "routing/static_route": "routes",
                  "firewall/rule": "rules", "firewall/alias": "aliases"}
        if path in tables:
            items = db[tables[path]]
            if method == "POST":
                body.pop("id", None)
                place = body.pop("placement", None)
                if path == "firewall/rule":
                    self._tracker += 1
                    body["tracker"] = str(self._tracker)
                    body.setdefault("disabled", False)
                if path == "routing/gateway" and any(g["name"] == body["name"] for g in items):
                    raise ApiError("POST routing/gateway: name already in use (mock)")
                if place is not None and self.honor_placement:
                    items.insert(int(place), body)
                else:
                    items.append(body)
                self._save()
                return body
            if method == "DELETE":
                idx = int(params.get("id", -1))
                if not 0 <= idx < len(items):
                    raise ApiError(f"DELETE {path}: no object with id {idx} (mock)")
                gone = items.pop(idx)
                self._save()
                return gone
        raise ApiError(f"{method} {path}: not supported by the mock")


# --------------------------------------------------------------------------
# SSH: a second connection for shell-level work
# --------------------------------------------------------------------------

LOG_FILES = {"status/logs/firewall": "/var/log/filter.log",
             "status/logs/system": "/var/log/system.log"}


class SshRunner:
    """One persistent ssh session running /bin/sh on the firewall. Commands go in on stdin
    and each ends with a marker line, so many commands share one login."""

    def __init__(self, argv, label="ssh"):
        self.argv = list(argv)      # e.g. ["ssh", "-p", "22", "admin@fw"]: the shell is added
        self.label = label
        self.proc = None
        self.lock = threading.Lock()
        self.lines = None

    def _start(self):
        import queue
        import subprocess
        self.proc = subprocess.Popen(self.argv + ["/bin/sh"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.lines = queue.Queue()

        def reader(proc, q):
            for raw in iter(proc.stdout.readline, b""):
                q.put(raw.decode("utf-8", "replace").rstrip("\r\n"))
            q.put(None)
        threading.Thread(target=reader, args=(self.proc, self.lines), daemon=True).start()

    def run(self, cmd, timeout=60):
        """Run cmd (stdout and stderr together); return its output. Raises ApiError."""
        import queue
        import time
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                self._start()
            mark = "__PFCLI_" + uuid.uuid4().hex + "__"
            script = f"( {cmd}\n) 2>&1 </dev/null; echo; echo {mark}$?\n"
            try:
                self.proc.stdin.write(script.encode("utf-8"))
                self.proc.stdin.flush()
            except OSError as e:
                self.close()
                raise ApiError(f"ssh to {self.label}: {e}")
            out, end = [], time.time() + timeout
            while True:
                try:
                    line = self.lines.get(timeout=max(0.1, end - time.time()))
                except queue.Empty:
                    self.close()
                    raise ApiError(f"ssh to {self.label}: no answer in {timeout} s")
                if line is None:
                    self.close()
                    raise ApiError(f"ssh to {self.label}: the connection closed "
                                   f"(check the key, user and host)")
                if line.startswith(mark):
                    if out and out[-1] == "":
                        out.pop()
                    return "\n".join(out)
                out.append(line)

    def stream(self, cmd):
        """Start cmd in its own ssh session; returns the Popen (read .stdout, then terminate)."""
        import subprocess
        return subprocess.Popen(self.argv + [cmd], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def close(self):
        if self.proc is not None:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.terminate()
            except OSError:
                pass
        self.proc = None


def ssh_argv(target, port=None, key=None, options=()):
    argv = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=15",
            "-o", "ConnectTimeout=10"]
    if port:
        argv += ["-p", str(port)]
    if key:
        argv += ["-i", os.path.expanduser(key), "-o", "IdentitiesOnly=yes"]
    for o in options:
        argv += ["-o", o]
    return argv + [target]


# --------------------------------------------------------------------------
# Backend: state and reversible actions
# --------------------------------------------------------------------------

class Backend:
    def __init__(self, api, label, ssh=None):
        self.api = api
        self.label = label  # host name or "mock"
        self.ssh = ssh      # SshRunner: shell commands and logs go over SSH when set
        self.ssh_failed = False

    def _use_ssh(self):
        return self.ssh is not None and not self.ssh_failed

    def _ssh_down(self, e):
        self.ssh_failed = True
        print(f"% SSH is not working ({e}); using the REST API instead.", file=sys.stderr)

    def shell(self, cmd, timeout=60):
        """Run a shell command on the firewall: over SSH when connected, else the REST API."""
        if self._use_ssh():
            try:
                return self.ssh.run(cmd, timeout)
            except ApiError as e:
                self._ssh_down(e)
        d = self.api.call("POST", "diagnostics/command_prompt", body={"command": cmd},
                          timeout=timeout) or {}
        return d.get("output") or ""

    # -- reading ------------------------------------------------------------
    def load(self):
        a = self.api
        host = a.call("GET", "system/hostname") or {}
        try:
            ver = a.call("GET", "system/version") or {}
        except ApiError:
            ver = {}
        cfg = a.call("GET", "interfaces") or []
        try:
            status = a.call("GET", "status/interfaces") or []
        except ApiError:
            status = []
        st_by = {}
        for s in status:
            for k in (s.get("name"), s.get("descr"), s.get("hwif")):
                if k:
                    st_by.setdefault(str(k).lower(), s)
        interfaces = {}
        for c in cfg:
            iid = c.get("id")
            s = st_by.get(str(iid).lower()) or st_by.get(str(c.get("descr", "")).lower()) or {}
            subnet = c.get("subnet")
            interfaces[iid] = {
                "id": iid,
                "name": c.get("descr") or str(iid).upper(),
                "hwif": c.get("if") or s.get("hwif") or "",
                "enable": bool(c.get("enable")),
                "typev4": c.get("typev4") or "none",
                "ipaddr": c.get("ipaddr"),
                "subnet": int(subnet) if str(subnet or "").isdigit() else None,
                "status": s.get("status") or "unknown",
                "live_ip": s.get("ipaddr") or None,
                "live_subnet": _prefix(s.get("subnet")),
                "mac": s.get("macaddr") or "",
            }
        gateways = {}
        for g in a.call("GET", "routing/gateways") or []:
            gateways[g["name"]] = {"name": g["name"], "interface": g.get("interface"),
                                   "gateway": g.get("gateway"), "descr": g.get("descr") or ""}
        routes = []
        for r in a.call("GET", "routing/static_routes") or []:
            routes.append({"network": r.get("network"), "gateway": r.get("gateway"),
                           "descr": r.get("descr") or "", "disabled": bool(r.get("disabled"))})
        rules = []
        for r in a.call("GET", "firewall/rules") or []:
            r = dict(r)
            r["interface"] = iface_list(r)
            rules.append(r)
        try:
            aliases = {x["name"]: x for x in (a.call("GET", "firewall/aliases") or [])}
        except ApiError:
            aliases = {}
        settings = {"hostname": {"hostname": host.get("hostname"), "domain": host.get("domain")}}
        for key, path, fields in SETTING_PATHS:
            if key == "hostname":
                continue
            try:
                d = a.call("GET", path) or {}
                settings[key] = {f: d.get(f) for f in fields}
            except ApiError:
                settings[key] = None
        try:
            settings["ntp"] = [{k: t.get(k) for k in ("timeserver", "type", "prefer", "noselect")}
                               for t in (a.call("GET", "services/ntp/time_servers") or [])]
        except ApiError:
            settings["ntp"] = None
        objects = {}
        for kind, spec in OBJ_KINDS.items():
            try:
                objects[kind] = list(a.call("GET", spec["list"]) or [])
            except ApiError:
                objects[kind] = None
        return {
            "objects": objects,
            "settings": settings,
            "hostname": host.get("hostname") or "pfsense",
            "version": ver.get("version") or "unknown",
            "interfaces": interfaces,
            "gateways": gateways,
            "routes": routes,
            "rules": rules,
            "aliases": aliases,
        }

    def get(self, path, params=None):
        """A read-only call for show commands. Logs are read over SSH when connected."""
        if path in LOG_FILES and self._use_ssh():
            n = int((params or {}).get("limit") or 100)
            try:
                out = self.ssh.run(f"tail -n {n} {LOG_FILES[path]}", 60)
                return [{"id": i, "text": t} for i, t in enumerate(out.splitlines()) if t]
            except ApiError as e:
                self._ssh_down(e)
        return self.api.call("GET", path, params=params)

    def post(self, path, body=None, timeout=None):
        """For diagnostics (ping, traceroute, reboot), not configuration."""
        if path == "diagnostics/command_prompt":
            return {"output": self.shell((body or {}).get("command", ""), timeout or 60)}
        if timeout:
            return self.api.call("POST", path, body=body or {}, timeout=timeout)
        return self.api.call("POST", path, body=body or {})

    # -- helpers --------------------------------------------------------------
    def _rules(self):
        out = []
        for r in self.api.call("GET", "firewall/rules") or []:
            r = dict(r)
            r["interface"] = iface_list(r)
            out.append(r)
        return out

    @staticmethod
    def _iface_positions(rules, iface):
        return [i for i, r in enumerate(rules)
                if iface in r["interface"] and not r.get("floating")]

    # -- actions --------------------------------------------------------------
    def execute(self, act):
        """Run one action; return the action that undoes it (or None)."""
        op = act["op"]
        a = self.api
        if op == "create_gateway":
            a.call("POST", "routing/gateway", body={
                "name": act["name"], "interface": act["interface"], "ipprotocol": "inet",
                "gateway": act["gateway"], "descr": act.get("descr", "")})
            return {"op": "delete_gateway", "name": act["name"]}
        if op == "delete_gateway":
            gws = a.call("GET", "routing/gateways") or []
            for g in gws:
                if g["name"] == act["name"]:
                    a.call("DELETE", "routing/gateway", params={"id": g["id"]})
                    return {"op": "create_gateway", "name": g["name"],
                            "interface": g.get("interface"), "gateway": g.get("gateway"),
                            "descr": g.get("descr") or ""}
            return None
        if op == "create_route":
            a.call("POST", "routing/static_route", body={
                "network": act["network"], "gateway": act["gateway"],
                "descr": act.get("descr", "")})
            return {"op": "delete_route", "network": act["network"], "gateway": act["gateway"]}
        if op == "delete_route":
            for r in a.call("GET", "routing/static_routes") or []:
                if r.get("network") == act["network"] and r.get("gateway") == act["gateway"]:
                    a.call("DELETE", "routing/static_route", params={"id": r["id"]})
                    return {"op": "create_route", "network": r["network"],
                            "gateway": r["gateway"], "descr": r.get("descr") or ""}
            raise ApiError(f"route {act['network']} via {act['gateway']} not found")
        if op == "patch_interface":
            cur = None
            for it in a.call("GET", "interfaces") or []:
                if it.get("id") == act["id"]:
                    cur = it
            if cur is None:
                raise ApiError(f"interface {act['id']} not found")
            old = {k: cur.get(k) for k in act["fields"]}
            a.call("PATCH", "interface", body=dict(act["fields"], id=act["id"]))
            return {"op": "patch_interface", "id": act["id"], "fields": old}
        if op == "create_rule":
            rules = self._rules()
            pos_list = self._iface_positions(rules, act["iface"])
            place = None
            if act.get("after"):
                for i in pos_list:
                    if tag_of(rules[i]) == act["after"]:
                        place = i + 1
                if place is None:
                    raise ApiError(f"rule {act['after']} not found on {act['iface']}")
            else:
                place = pos_list[0] if pos_list else len(rules)
            body = rule_body(act["rule"])
            body.update({"interface": [act["iface"]], "ipprotocol": "inet",
                         "placement": place})
            a.call("POST", "firewall/rule", body=body)
            return {"op": "delete_rule", "iface": act["iface"], "tag": act["tag"]}
        if op == "delete_rule":
            rules = self._rules()
            prev_tag = None
            for i in self._iface_positions(rules, act["iface"]):
                t = tag_of(rules[i])
                if t == act["tag"]:
                    a.call("DELETE", "firewall/rule", params={"id": rules[i]["id"]})
                    return {"op": "create_rule", "iface": act["iface"], "tag": act["tag"],
                            "rule": rule_body(rules[i]), "after": prev_tag}
                prev_tag = t
            raise ApiError(f"rule {act['tag']} not found on {act['iface']}")
        if op == "create_alias":
            a.call("POST", "firewall/alias", body={
                "name": act["name"], "type": act.get("type", "port"),
                "address": act["address"], "descr": act.get("descr", "")})
            return {"op": "delete_alias", "name": act["name"]}
        if op == "delete_alias":
            for x in a.call("GET", "firewall/aliases") or []:
                if x["name"] == act["name"]:
                    a.call("DELETE", "firewall/alias", params={"id": x["id"]})
                    return {"op": "create_alias", "name": x["name"], "type": x.get("type"),
                            "address": x.get("address"), "descr": x.get("descr") or ""}
            raise ApiError(f"alias {act['name']} not found")
        if op == "patch_setting":
            cur = a.call("GET", act["path"]) or {}
            old = {k: cur.get(k) for k in act["fields"]}
            a.call("PATCH", act["path"], body=act["fields"])
            return {"op": "patch_setting", "path": act["path"], "fields": old,
                    "label": act.get("label", "")}
        if op == "create_ntp":
            a.call("POST", "services/ntp/time_server", body=act["server"])
            return {"op": "delete_ntp", "timeserver": act["server"]["timeserver"]}
        if op == "delete_ntp":
            for t in a.call("GET", "services/ntp/time_servers") or []:
                if t.get("timeserver") == act["timeserver"]:
                    a.call("DELETE", "services/ntp/time_server", params={"id": t["id"]})
                    return {"op": "create_ntp", "server": {
                        k: t.get(k) for k in ("timeserver", "type", "prefer", "noselect")}}
            raise ApiError(f"time server {act['timeserver']} not found")
        if op in ("create_obj", "delete_obj", "patch_obj"):
            spec = OBJ_KINDS[act["kind"]]
            if op == "create_obj":
                a.call("POST", spec["item"], body=act["body"])
                return {"op": "delete_obj", "kind": act["kind"], "key": act["key"]}
            for x in a.call("GET", spec["list"]) or []:
                if spec["key"](x) != act["key"]:
                    continue
                params = {"id": x["id"]}
                if "parent_id" in x:
                    params["parent_id"] = x["parent_id"]
                if op == "delete_obj":
                    a.call("DELETE", spec["item"], params=params)
                    return {"op": "create_obj", "kind": act["kind"], "key": act["key"],
                            "body": obj_body(act["kind"], x)}
                old = {f: x.get(f) for f in act["fields"]}
                body = dict(act["fields"], id=x["id"])
                if "parent_id" in x:
                    body["parent_id"] = x["parent_id"]
                a.call("PATCH", spec["item"], body=body)
                return {"op": "patch_obj", "kind": act["kind"], "key": act["key"], "fields": old}
            raise ApiError(f"{act['kind']} {act['key']} not found")
        if op == "verify_order":
            rules = self._rules()
            got = [tag_of(rules[i]) for i in self._iface_positions(rules, act["iface"])]
            want = act["tags"]
            if got[: len(want)] != want:
                raise ApiError(
                    f"pfSense did not keep the managed rules in order on {act['iface']} "
                    f"(wanted them at the top). The REST API package may not support "
                    f"'placement'; check it on a lab firewall.")
            return None
        raise ApiError(f"unknown action {op}")

    def apply(self, cats):
        order = ["interface", "routing", "firewall"]
        for c in order + sorted(c for c in cats if c not in order):
            if c in cats:
                self.api.call("POST", f"{c}/apply")


def action_category(act):
    op = act["op"]
    if op in ("create_rule", "delete_rule", "create_alias", "delete_alias"):
        return "firewall"
    if op == "patch_interface":
        return "interface"
    if op in ("create_route", "delete_route", "create_gateway", "delete_gateway"):
        return "routing"
    if op in ("create_obj", "delete_obj", "patch_obj"):
        return OBJ_KINDS[act["kind"]]["apply"]
    if op == "patch_setting" and act["path"].startswith("firewall/"):
        return "firewall"
    return None


def is_risky(actions):
    """Rule and interface changes can cut off access: they need a confirmed commit."""
    return any(a["op"] in ("create_rule", "delete_rule", "patch_interface") or
               (a["op"] in ("create_obj", "delete_obj", "patch_obj")
                and a["kind"] in ("port_forward", "outbound_nat"))
               or (a["op"] == "patch_setting" and a.get("label") == "natmode")
               for a in actions)


# --------------------------------------------------------------------------
# Planner: live + candidate -> actions
# --------------------------------------------------------------------------

AUTO_GW_DESCR = "added by "  # gateways the tools create for a new next hop


def _descr_key(x):
    return tag_of(x) or None


# Lists in the REST API that front ends can manage as whole objects.
# key: how an object is named; fields: what the tools compare and write;
# apply: the apply endpoint prefix (None = applied by the API call itself).
OBJ_KINDS = {
    "alias": {"list": "firewall/aliases", "item": "firewall/alias", "apply": "firewall",
              "key": lambda x: x.get("name"), "fields": ("name", "type", "address", "descr")},
    "port_forward": {"list": "firewall/nat/port_forwards", "item": "firewall/nat/port_forward",
                     "apply": "firewall", "key": _descr_key,
                     "fields": ("interface", "ipprotocol", "protocol", "source", "source_port",
                                "destination", "destination_port", "target", "local_port",
                                "descr", "disabled", "associated_rule_id")},
    "outbound_nat": {"list": "firewall/nat/outbound/mappings",
                     "item": "firewall/nat/outbound/mapping", "apply": "firewall",
                     "key": _descr_key,
                     "fields": ("interface", "protocol", "source", "source_port", "destination",
                                "destination_port", "target", "static_nat_port", "descr",
                                "disabled")},
    "host_override": {"list": "services/dns_resolver/host_overrides",
                      "item": "services/dns_resolver/host_override",
                      "apply": "services/dns_resolver",
                      "key": lambda x: f"{x.get('host')}.{x.get('domain')}".lower(),
                      "fields": ("host", "domain", "ip", "descr")},
    "dhcp_static": {"list": "services/dhcp_server/static_mappings",
                    "item": "services/dhcp_server/static_mapping",
                    "apply": "services/dhcp_server",
                    "key": lambda x: (x.get("mac") or "").lower(),
                    "fields": ("parent_id", "mac", "ipaddr", "hostname", "descr")},
    "dhcp_server": {"list": "services/dhcp_servers", "item": "services/dhcp_server",
                    "apply": "services/dhcp_server", "key": lambda x: x.get("id"),
                    "fields": ("enable", "range_from", "range_to", "gateway", "dnsserver",
                               "domain", "defaultleasetime"), "patch_only": True},
}


def _norm(v):
    if v in ("", [], None):
        return None
    if isinstance(v, list):
        return [str(x) for x in v]
    return v


def obj_body(kind, x):
    return {f: x.get(f) for f in OBJ_KINDS[kind]["fields"] if f in x}

# (key in live["settings"], API path, fields the tools read and write)
SETTING_PATHS = [
    ("natmode", "firewall/nat/outbound/mode", ("mode",)),
    ("hostname", "system/hostname", ("hostname", "domain")),
    ("dns", "system/dns", ("dnsserver",)),
    ("timezone", "system/timezone", ("timezone",)),
    ("logs", "status/logs/settings", ("enableremotelogging", "remoteserver", "remoteserver2",
                                      "remoteserver3", "logall")),
]


def managed_rules(rules, iface, ns_re):
    out = []
    for r in rules:
        if iface in r["interface"] and not r.get("floating"):
            t = tag_of(r)
            if t and re.match(ns_re, t):
                out.append((t, canon_rule(r)))
    return out


def plan(live, cand, ns_re):
    """cand has interfaces, gateways, routes (same shape as live) and
    managed: {iface_id: [(tag, rule_dict), ...]} in the wanted order."""
    acts = []
    late = []
    if "aliases" in cand:
        prefix = cand.get("alias_prefix", "\x00")
        lmine = {n: x for n, x in live["aliases"].items()
                 if (x.get("descr") or "").startswith(prefix)}
        for n, x in cand["aliases"].items():
            old = lmine.get(n)
            if old is None or list(old.get("address") or []) != list(x["address"]) \
                    or (old.get("descr") or "") != x["descr"]:
                if old is not None:
                    late.append({"op": "delete_alias", "name": n})
                acts.append({"op": "create_alias", "name": n + ("" if old is None else ""),
                             "type": "port", "address": x["address"], "descr": x["descr"]})
        for n in lmine:
            if n not in cand["aliases"]:
                late.append({"op": "delete_alias", "name": n})
    for kind, want in (cand.get("objects") or {}).items():
        spec = OBJ_KINDS[kind]
        have = (live.get("objects") or {}).get(kind)
        if have is None:
            if want.get("items"):
                raise ApiError(f"this firewall's REST API does not offer {spec['list']}")
            continue
        own = want.get("owned", lambda x: True)
        lmine = {spec["key"](x): x for x in have if own(x)}
        items = want.get("items", {})
        order = want.get("order", {})
        creates, deletes = [], []
        for key, body in items.items():
            old = lmine.get(key)
            if old is None:
                if spec.get("patch_only"):
                    continue
                creates.append({"op": "create_obj", "kind": kind, "key": key, "body": body})
                continue
            fields = {f: v for f, v in body.items()
                      if f in spec["fields"] and _norm(old.get(f)) != _norm(v)}
            if fields:
                acts.append({"op": "patch_obj", "kind": kind, "key": key, "fields": fields})
        if not spec.get("patch_only"):
            for key in lmine:
                if key not in items:
                    deletes.append({"op": "delete_obj", "kind": kind, "key": key})
        ofn = want.get("order_fn", lambda x: 0)
        creates.sort(key=lambda x: order.get(x["key"], ofn(x["body"])))
        deletes.sort(key=lambda x: -ofn(lmine[x["key"]]))
        acts.extend(creates)
        late[:0] = deletes
    ls, cs = live.get("settings"), cand.get("settings")
    if ls and cs:
        for key, path, _ in SETTING_PATHS:
            if ls.get(key) is None or cs.get(key) is None:
                continue
            fields = {f: v for f, v in cs[key].items() if ls[key].get(f) != v}
            if fields:
                acts.append({"op": "patch_setting", "path": path, "fields": fields, "label": key})
        if ls.get("ntp") is not None and cs.get("ntp") is not None:
            lnt = {t["timeserver"]: t for t in ls["ntp"]}
            cnt = {t["timeserver"]: t for t in cs["ntp"]}
            for n, t in cnt.items():
                if n not in lnt:
                    acts.append({"op": "create_ntp", "server": t})
                elif lnt[n] != t:
                    late.append({"op": "delete_ntp", "timeserver": n})
                    late.append({"op": "create_ntp", "server": t})
            for n in lnt:
                if n not in cnt:
                    late.append({"op": "delete_ntp", "timeserver": n})
    used = {r["gateway"] for r in cand["routes"]}
    for name, g in live["gateways"].items():
        if (g.get("descr") or "").startswith(AUTO_GW_DESCR) and name not in used:
            late.append({"op": "delete_gateway", "name": name})
    for name, g in cand["gateways"].items():
        if name not in used and (g.get("descr") or "").startswith(AUTO_GW_DESCR):
            continue
        if name not in live["gateways"]:
            acts.append({"op": "create_gateway", "name": name, "interface": g["interface"],
                         "gateway": g["gateway"], "descr": g.get("descr", "")})
    for iid, ci in cand["interfaces"].items():
        li = live["interfaces"][iid]
        fields = {}
        for f in ("enable", "ipaddr", "subnet"):
            if ci[f] != li[f]:
                fields[f] = ci[f]
        if "ipaddr" in fields or "subnet" in fields:
            fields["ipaddr"], fields["subnet"] = ci["ipaddr"], ci["subnet"]
        if fields:
            acts.append({"op": "patch_interface", "id": iid, "fields": fields})

    def rkey(r):
        return (r["network"], r["gateway"])
    lk = {rkey(r): r for r in live["routes"]}
    ck = {rkey(r): r for r in cand["routes"]}
    for k, r in lk.items():
        if k not in ck or ck[k].get("descr", "") != r.get("descr", ""):
            acts.append({"op": "delete_route", "network": k[0], "gateway": k[1]})
    for k, r in ck.items():
        if k not in lk or lk[k].get("descr", "") != r.get("descr", ""):
            acts.append({"op": "create_route", "network": k[0], "gateway": k[1],
                         "descr": r.get("descr", "")})

    for iid, desired in cand.get("managed", {}).items():
        current = managed_rules(live["rules"], iid, ns_re)
        want = [(t, canon_rule(r)) for t, r in desired]
        if current == want:
            continue
        keep = [c for c in current if c in want]
        if keep != [w for w in want if w in keep]:
            keep = []  # order changed: rebuild the whole block
        for item in current:
            if item not in keep:
                acts.append({"op": "delete_rule", "iface": iid, "tag": item[0]})
        prev = None
        for (t, r), w in zip(desired, want):
            if w not in keep:
                acts.append({"op": "create_rule", "iface": iid, "tag": t,
                             "rule": rule_body(r), "after": prev})
            prev = t
        if want:
            acts.append({"op": "verify_order", "iface": iid, "tags": [t for t, _ in want]})
    return acts + late


def describe_action(act, live):
    names = {k: v["name"] for k, v in live["interfaces"].items()}
    op = act["op"]
    if op == "create_gateway":
        return f"add gateway {act['name']} = {act['gateway']} on {names.get(act['interface'], act['interface'])}"
    if op in ("create_obj", "delete_obj", "patch_obj"):
        label = {"alias": "object", "port_forward": "port forward (destination NAT)",
                 "outbound_nat": "outbound NAT mapping", "host_override": "DNS host override",
                 "dhcp_static": "DHCP reservation", "dhcp_server": "DHCP server"}[act["kind"]]
        if op == "create_obj":
            b = act["body"]
            extra = ""
            if act["kind"] == "alias":
                extra = f" ({b.get('type')}: {' '.join(b.get('address') or [])})"
            elif act["kind"] == "port_forward":
                extra = (f": {b.get('protocol')} {b.get('destination')}:{b.get('destination_port')}"
                         f" on {b.get('interface')} -> {b.get('target')}:{b.get('local_port')}")
            elif act["kind"] == "outbound_nat":
                extra = f": {b.get('source')} out {b.get('interface')} as {b.get('target')}"
            elif act["kind"] == "host_override":
                extra = f" = {' '.join(b.get('ip') or [])}"
            elif act["kind"] == "dhcp_static":
                extra = f" = {b.get('ipaddr')}"
            return f"add {label} {act['key']}{extra}"
        if op == "delete_obj":
            return f"remove {label} {act['key']}"
        f = ", ".join(f"{k}={v}" for k, v in act["fields"].items())
        return f"change {label} {act['key']}: {f}"
    if op == "patch_setting":
        f = ", ".join(f"{k}={v}" for k, v in act["fields"].items())
        return f"change system setting ({act.get('label') or act['path']}): {f}"
    if op == "create_ntp":
        return f"add NTP server {act['server']['timeserver']}"
    if op == "delete_ntp":
        return f"remove NTP server {act['timeserver']}"
    if op == "delete_gateway":
        return f"remove gateway {act['name']} (no route uses it any more)"
    if op == "create_route":
        return f"add static route {act['network']} via {act['gateway']}"
    if op == "delete_route":
        return f"remove static route {act['network']} via {act['gateway']}"
    if op == "patch_interface":
        f = ", ".join(f"{k}={v}" for k, v in act["fields"].items())
        return f"change interface {names.get(act['id'], act['id'])}: {f}"
    if op == "create_rule":
        r = act["rule"]
        port = f":{r['destination_port']}" if r.get("destination_port") else ""
        proto = r.get("protocol") or "any"
        return (f"add rule on {names.get(act['iface'], act['iface'])}: {r['type']} {proto} "
                f"{r['source']} -> {r['destination']}{port}  {act['tag']}")
    if op == "delete_rule":
        return f"remove rule {act['tag']} from {names.get(act['iface'], act['iface'])}"
    if op == "create_alias":
        return f"add port alias {act['name']} = {' '.join(act['address'])}"
    if op == "delete_alias":
        return f"remove port alias {act['name']}"
    if op == "verify_order":
        return None
    return str(act)


# --------------------------------------------------------------------------
# Journal, audit and commit
# --------------------------------------------------------------------------

def _safe(name):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", name)


def audit(tool, host, event, detail=None):
    os.makedirs(STATE_DIR, exist_ok=True)
    rec = {"time": now_iso(), "user": getpass.getuser(), "tool": tool, "host": host,
           "event": event}
    if detail is not None:
        rec["detail"] = detail
    with open(os.path.join(STATE_DIR, "audit.log"), "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


class Committer:
    def __init__(self, backend, tool, out=print):
        self.backend = backend
        self.tool = tool
        self.out = out
        self.lock = threading.RLock()
        self.timer = None
        self.pending_id = None
        os.makedirs(STATE_DIR, exist_ok=True)
        self.path = os.path.join(STATE_DIR, f"journal-{_safe(backend.label)}.json")

    # -- journal ------------------------------------------------------------
    def journal(self):
        if not os.path.exists(self.path):
            return []
        with open(self.path, encoding="utf-8") as f:
            return json.load(f)

    def _save(self, entries):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(entries, f, indent=1)
        os.replace(tmp, self.path)

    def _update(self, eid, **fields):
        entries = self.journal()
        for e in entries:
            if e["id"] == eid:
                e.update(fields)
        self._save(entries)

    # -- commit -------------------------------------------------------------
    def commit(self, actions, commands, comment="", confirm_minutes=None, progress=None):
        """Run actions. Returns True on success. On any failure the actions
        already done are undone."""
        with self.lock:
            done, undo = [], []
            cats = set()
            try:
                for i, act in enumerate(actions):
                    inv = self.backend.execute(act)
                    done.append(act)
                    if progress:
                        progress(i + 1, len(actions) + 1)
                    if inv is not None:
                        undo.append(inv)
                    c = action_category(act)
                    if c:
                        cats.add(c)
                self.backend.apply(cats)
                self._drop_denied(done)
                if progress:
                    progress(len(actions) + 1, len(actions) + 1)
            except ApiError as e:
                self.out(f"% Commit failed: {e}")
                if undo:
                    self.out("% Undoing the part that was applied...")
                    self._undo(undo, cats)
                audit(self.tool, self.backend.label, "commit-failed",
                      {"error": str(e), "commands": commands})
                return False
            entry = {"id": uuid.uuid4().hex[:8], "time": now_iso(), "user": getpass.getuser(),
                     "tool": self.tool, "comment": comment, "commands": commands,
                     "actions": done, "undo": undo, "categories": sorted(cats),
                     "state": "unconfirmed" if confirm_minutes else "committed"}
            entries = self.journal()
            entries.append(entry)
            self._save(entries)
            audit(self.tool, self.backend.label, "commit",
                  {"id": entry["id"], "commands": commands, "confirm_minutes": confirm_minutes})
            if confirm_minutes:
                self.pending_id = entry["id"]
                self.timer = threading.Timer(confirm_minutes * 60, self._expired)
                self.timer.daemon = True
                self.timer.start()
            return True

    def _drop_denied(self, done):
        """A new deny or block entry also ends the connections it covers that are already
        open, as an IOS ACL does to every packet and PAN-OS does by session rematch.
        pf would otherwise keep those states alive."""
        pairs = set()
        aliases = None
        for act in done:
            if act["op"] != "create_rule" or act["rule"].get("type") not in ("block", "reject"):
                continue
            r = act["rule"]
            ends = []
            for side in ("source", "destination"):
                v = (r.get(side) or "any").lstrip("!")
                if parse_ip(v) or parse_cidr(v):
                    ends.append([v])
                elif v == "any" or ":" in v or v in self._iface_ids():
                    ends.append([None])
                else:
                    if aliases is None:
                        aliases = {x.get("name"): x for x in self.backend.get("firewall/aliases") or []}
                    al = aliases.get(v) or {}
                    got = [x for x in al.get("address") or [] if parse_ip(x) or parse_cidr(x)]
                    ends.append(got or [None])
            for src in ends[0]:
                for dst in ends[1]:
                    if src or dst:
                        pairs.add((src, dst))
        total = 0
        for src, dst in sorted(pairs, key=str):
            try:
                total += kill_states(self.backend, src, dst)
            except (ApiError, CliError) as e:
                self.out(f"% Could not end open connections for {src or 'any'} -> {dst or 'any'}: {e}")
        if total:
            audit(self.tool, self.backend.label, "deny-ended-connections", {"count": total})

    def _iface_ids(self):
        if not hasattr(self, "_ifids"):
            self._ifids = {i.get("id") for i in self.backend.get("interfaces") or []}
        return self._ifids

    def _undo(self, undo, cats):
        ok = True
        for inv in reversed(undo):
            try:
                self.backend.execute(inv)
            except ApiError as e:
                ok = False
                self.out(f"% Could not undo ({e}): {inv}")
        try:
            self.backend.apply(cats or {"firewall", "routing", "interface"})
        except ApiError as e:
            ok = False
            self.out(f"% Could not apply the undo: {e}")
        return ok

    def _expired(self):
        with self.lock:
            if self.pending_id is None:
                return
            self.out("\n% Commit was not confirmed in time: rolling it back...")
            self.rollback(self.pending_id, reason="confirm timer expired")

    def confirm(self):
        with self.lock:
            if self.pending_id is None:
                return False
            if self.timer:
                self.timer.cancel()
            self._update(self.pending_id, state="committed", confirmed=now_iso())
            audit(self.tool, self.backend.label, "confirm", {"id": self.pending_id})
            self.pending_id = None
            self.timer = None
            return True

    def last_id(self):
        e = self.last_entry()
        return e["id"] if e else ""

    def rollback_since(self, mark, reason="manual"):
        """Undo, newest first, every commit made after the commit with id mark ("" = all)."""
        with self.lock:
            ids = [e["id"] for e in self.journal()]
            start = ids.index(mark) + 1 if mark in ids else 0
            todo = [e for e in self.journal()[start:] if e["state"] in ("committed", "unconfirmed")]
            ok = True
            for e in reversed(todo):
                ok = self.rollback(e["id"], reason=reason, quiet=True) and ok
            return len(todo), ok

    def last_entry(self):
        for e in reversed(self.journal()):
            if e["state"] in ("committed", "unconfirmed"):
                return e
        return None

    def rollback(self, eid=None, reason="manual", quiet=False):
        with self.lock:
            entries = self.journal()
            target = None
            for e in reversed(entries):
                if e["state"] in ("committed", "unconfirmed") and (eid is None or e["id"] == eid):
                    target = e
                    break
            if target is None:
                self.out("% Nothing to roll back.")
                return False
            if self.pending_id == target["id"]:
                if self.timer:
                    self.timer.cancel()
                self.pending_id = None
                self.timer = None
            ok = self._undo(target["undo"], set(target.get("categories") or []))
            self._update(target["id"], state="rolled-back" if ok else "rollback-failed",
                         rolled_back=now_iso(), rollback_reason=reason)
            audit(self.tool, self.backend.label, "rollback",
                  {"id": target["id"], "ok": ok, "reason": reason})
            if not ok or not quiet:
                self.out(f"% Rolled back commit {target['id']}." if ok
                         else f"% Rollback of {target['id']} was incomplete: check the firewall.")
            return ok


# --------------------------------------------------------------------------
# Monitoring helpers shared by both front ends
# --------------------------------------------------------------------------

FILTERLOG_RE = re.compile(r"^(\w+\s+\d+ [\d:]+) \S+ filterlog\[\d+\]: (.*)$")


def parse_filterlog(text):
    """One pfSense filterlog line -> dict, or None for lines it cannot read (IPv6 too)."""
    mt = FILTERLOG_RE.match(text or "")
    if not mt:
        return None
    f = mt.group(2).split(",")
    if len(f) < 20 or f[8] != "4":
        return None
    out = {"time": mt.group(1), "tracker": f[3], "hwif": f[4], "action": f[6],
           "direction": f[7], "proto": f[16], "src": f[18], "dst": f[19],
           "sport": None, "dport": None}
    if f[16] in ("tcp", "udp") and len(f) > 21:
        out["sport"], out["dport"] = f[20], f[21]
    return out


def firewall_log(backend, limit=500):
    rows = []
    for e in backend.get("status/logs/firewall", {"limit": limit}) or []:
        x = parse_filterlog(e.get("text", ""))
        if x:
            rows.append(x)
    return rows


def kill_states(backend, src=None, dst=None):
    """Kill pf states from src (and to dst). Exact and atomic, unlike deleting by list id."""
    for x in (src, dst):
        if x is not None and not (parse_ip(x) or parse_cidr(x)):
            raise CliError(f"% {x} is not an address or network.")
    if src is None and dst is None:
        cmd = "pfctl -F states"
    elif dst is None:
        cmd = f"pfctl -k {src}"
    else:
        cmd = f"pfctl -k {src or '0.0.0.0/0'} -k {dst}"
    out = (backend.post("diagnostics/command_prompt", {"command": cmd}, timeout=60) or {}).get("output", "")
    if dst is None and src is not None:
        out2 = (backend.post("diagnostics/command_prompt",
                             {"command": f"pfctl -k 0.0.0.0/0 -k {src}"}, timeout=60) or {}).get("output", "")
        out = out + "\n" + out2
    n = sum(int(m) for m in re.findall(r"killed (\d+) states", out))
    if cmd == "pfctl -F states":
        m = re.search(r"(\d+) states cleared", out)
        n = int(m.group(1)) if m else n
    audit("pfsense-cli", backend.label, "kill-states", {"src": src, "dst": dst, "count": n})
    return n


def rule_counters(backend, labels=None):
    """{tracker: packets} from pf's per-rule counters (pfctl -vvsr). Fills labels with
    {tracker: description} for every rule, pfSense's own built-in rules too."""
    out = (backend.post("diagnostics/command_prompt", {"command": "pfctl -vvsr"}, timeout=60)
           or {}).get("output", "")
    counts, cur = {}, None
    for line in out.splitlines():
        m = re.search(r"ridentifier (\d+)", line)
        if line.startswith("@"):
            cur = m.group(1) if m else None
            lb = re.search(r'label "(?:descr=)?([^"]*)"', line)
            if cur and lb and labels is not None:
                labels.setdefault(cur, lb.group(1))
        elif cur and "Packets:" in line:
            m2 = re.search(r"Packets:\s*(\d+)", line)
            if m2:
                counts[cur] = counts.get(cur, 0) + int(m2.group(1))
            cur = None
    return counts


def clear_rule_counters(backend):
    backend.post("diagnostics/command_prompt", {"command": "pfctl -z"}, timeout=60)
    audit("pfsense-cli", backend.label, "clear-counters", {})


# --------------------------------------------------------------------------
# Shell base
# --------------------------------------------------------------------------

class ShellBase:
    tool = "pfsense-cli"
    API_ERROR = "% pfSense API error: {}"
    ns_re = r"^$"  # tags this front end manages

    def __init__(self, backend):
        self.backend = backend
        self.reader = LineReader()
        self.committer = Committer(backend, self.tool, out=self._async_out)
        self.capture = None
        self.out_buf = None
        self.term_length = 24
        self.term_width = 80
        self.live = backend.load()
        self.ops = []          # staged commands (front-end specific dicts)
        self.op_lines = []     # the command lines that staged them
        self.running = True

    # -- output -------------------------------------------------------------
    def p(self, text=""):
        if self.capture is not None:
            self.capture.extend(str(text).split("\n"))
        elif self.out_buf is not None:
            self.out_buf.extend(str(text).split("\n"))
        else:
            print(text)

    def flush(self):
        if self.out_buf:
            lines, self.out_buf = self.out_buf, []
            self.page(lines)

    def ask(self, question, default="y"):
        self.flush()
        return ask(question, default)

    def page(self, lines):
        """Print lines, pausing with --More-- every terminal length."""
        n = self.term_length
        if not self.reader.tty or not n or len(lines) < n:
            for l in lines:
                print(l)
            return
        i = 0
        step = n - 1
        while i < len(lines):
            for l in lines[i:i + step]:
                print(l)
            i += step
            if i >= len(lines):
                break
            sys.stdout.write(" --More-- ")
            sys.stdout.flush()
            try:
                k = self.reader._getkey()
            except IdleTimeout:
                k = "q"
            sys.stdout.write("\r" + " " * 10 + "\r")
            if k in ("\r", "\n"):
                step = 1
            elif k == " ":
                step = n - 1
            else:
                break

    def working(self, text="Working"):
        """A progress line while a slow API call runs; erased when it ends. Terminals only."""
        shell = self

        class _W:
            def __enter__(self):
                self.stop = threading.Event()
                if not (sys.stdout.isatty() and shell.capture is None):
                    return self
                shell.flush()

                def spin():
                    n = 0
                    while not self.stop.wait(0.4):
                        n += 1
                        sys.stdout.write(f"\r{text}{'.' * (n % 4):<3}")
                        sys.stdout.flush()
                    sys.stdout.write("\r" + " " * (len(text) + 4) + "\r")
                    sys.stdout.flush()
                self.t = threading.Thread(target=spin, daemon=True)
                self.t.start()
                return self

            def __exit__(self, *a):
                self.stop.set()
                if getattr(self, "t", None):
                    self.t.join()
                return False
        return _W()

    def _async_out(self, text):
        if self.out_buf and threading.current_thread() is threading.main_thread():
            self.flush()
        print(text)
        sys.stdout.flush()

    def refresh(self):
        self.live = self.backend.load()

    # -- to override --------------------------------------------------------
    def prompt(self):
        raise NotImplementedError

    def root(self):
        raise NotImplementedError

    def before_prompt(self):
        pass

    def on_ctrl_c(self):
        pass

    def on_ctrl_z(self):
        pass

    def preprocess(self, line):
        """Return (root, line) to use for this line (e.g. 'do', 'run')."""
        return self.root(), line

    def help_lines(self, options, partial):
        if partial is not None:
            return ["  ".join(w for w, _ in options)] if options else []
        width = max((len(w) for w, _ in options), default=0)
        return [f"  {w.ljust(width)}  {h}".rstrip() for w, h in options]

    def error_lines(self, line, err, tokens):
        if err.msg == "ambiguous":
            return [f'% Ambiguous command:  "{line.strip()}"']
        if err.msg == "invalid":
            col = len(self.prompt()) + tokens[err.pos][1] if err.pos is not None and err.pos < len(tokens) else None
            if col is not None and col < len(self.prompt()):
                col = None
            out = []
            if col is not None:
                out.append(" " * col + "^")
            out.append("% Invalid input detected at '^' marker.")
            return out
        if err.msg == "incomplete":
            return ["% Incomplete command."]
        if err.pos is not None and err.pos < len(tokens):
            col = len(self.prompt()) + tokens[err.pos][1]
            return [" " * col + "^", err.msg]
        return [err.msg]

    # -- help / completion --------------------------------------------------
    def show_help(self, buf):
        root, text = self.preprocess(buf)
        offset = len(buf) - len(text)
        toks = split_tokens(text)
        partial = None
        if toks and not text.endswith(" "):
            partial = toks[-1][0]
            toks = toks[:-1]
        words = [t for t, _ in toks]
        try:
            w = walk(root, words)
            if w.node.custom is not None:
                opts = w.node.custom.options(w.rest, partial)
            else:
                opts = node_options(w.node, partial)
        except CliError as e:
            for l in self.error_lines(buf, e, [(t, s + offset) for t, s in toks]):
                print(l)
            return
        if not opts:
            print("% Unrecognized command")
            return
        for l in self.help_lines(opts, partial):
            print(l)

    def complete(self, buf):
        root, text = self.preprocess(buf)
        if not text or text.endswith(" "):
            return None
        toks = split_tokens(text)
        partial = toks[-1][0]
        try:
            w = walk(root, [t for t, _ in toks[:-1]])
            if w.node.custom is not None:
                opts = w.node.custom.options(w.rest, partial)
            else:
                opts = node_options(w.node, partial)
        except CliError:
            return None
        placeholders = {"WORD", "LINE", "A.B.C.D", "A.B.C.D/N", "NAME", "VALUE"}
        words = [o for o, _ in opts if not o.startswith("<") and o not in placeholders
                 and o.lower().startswith(partial.lower())]
        if len(words) == 1:
            return buf[: len(buf) - len(partial)] + words[0] + " "
        return None

    # -- execute ------------------------------------------------------------
    def execute(self, line):
        filt = None
        if " | " in line:
            line, filt = line.split(" | ", 1)
        root, text = self.preprocess(line)
        offset = len(line) - len(text)
        toks = split_tokens(text)
        if not toks:
            return
        if filt is not None:
            self.capture = []
        self.out_buf = []
        try:
            try:
                w = walk(root, [t for t, _ in toks])
                vals = list(w.vals)
                if w.node.custom is not None:
                    vals.append(w.node.custom.parse(w.rest, w.rest_index))
                if w.node.func is None:
                    raise CliError("incomplete")
                w.node.func(vals, w.kws)
            except CliError as e:
                shifted = [(t, s + offset) for t, s in toks]
                for l in self.error_lines(line, e, shifted):
                    self.p(l)
            except ApiError as e:
                self.p(self.API_ERROR.format(e))
        finally:
            if filt is not None:
                lines, self.capture = self.capture, None
                self.out_buf.extend(self.apply_filter(lines, filt))
            lines, self.out_buf = self.out_buf, None
            self.page(lines)

    def apply_filter(self, lines, filt):
        parts = filt.split(None, 1)
        if not parts:
            return lines
        how = parts[0].lower()
        pat = parts[1].strip() if len(parts) > 1 else ""
        if len(pat) >= 2 and pat[0] == pat[-1] and pat[0] in "\"'":
            pat = pat[1:-1]            # PAN-OS style: | match "a|b"
        if how == "except":
            how = "exclude"            # PAN-OS name for exclude
        try:
            rx = re.compile(pat)
        except re.error:
            return ["% Invalid regular expression"]
        for name in ("include", "exclude", "begin", "section", "count", "match",
                     "redirect", "append", "tee"):
            if name.startswith(how):
                how = name
                break
        if how in ("redirect", "append", "tee"):
            path = os.path.expanduser(pat.strip())
            if not path:
                return ["% A file name is needed"]
            try:
                with open(path, "a" if how == "append" else "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
            except OSError as e:
                return [f"% Could not write {path}: {e}"]
            return lines if how == "tee" else []
        if how == "count":
            return [f"Number of lines which match regexp = {sum(1 for l in lines if rx.search(l))}"]
        if how == "section":
            out, keep = [], False
            for l in lines:
                if l and not l[0].isspace():
                    keep = bool(rx.search(l))
                elif l.strip() and rx.search(l):
                    keep = keep or True
                if keep or rx.search(l):
                    out.append(l)
            return out
        if how in ("include", "match"):
            return [l for l in lines if rx.search(l)]
        if how == "exclude":
            return [l for l in lines if not rx.search(l)]
        if how == "begin":
            for i, l in enumerate(lines):
                if rx.search(l):
                    return lines[i:]
            return []
        return ["% Unknown filter " + how]

    # -- loop ---------------------------------------------------------------
    def loop(self):
        while self.running:
            self.before_prompt()
            try:
                line = self.reader.read(self.prompt(), self.show_help, self.complete)
            except EOFError:
                break
            except IdleTimeout:
                print("\n% Session idle timeout exceeded; logging out.")
                break
            except KeyboardInterrupt:
                line = "\x03"
            if line is None:
                continue
            if line == "\x03":
                self.on_ctrl_c()
                continue
            if line == "\x1a":
                self.on_ctrl_z()
                continue
            if line.strip().startswith("!"):
                continue
            self.execute(line)
        self.on_exit()

    def on_exit(self):
        if self.committer.pending_id:
            print("% A commit is waiting for confirmation.")
            if ask("Keep it (confirm) instead of rolling it back? [y/N] ", default="n"):
                self.committer.confirm()
                print("% Confirmed.")
            else:
                self.committer.rollback(self.committer.pending_id, reason="session ended")
        if self.ops:
            print(f"% {len(self.ops)} staged change(s) were not committed and are discarded.")
        if self.backend.ssh is not None:
            self.backend.ssh.close()
        audit(self.tool, self.backend.label, "logout")


ENV_KEYS = ("HOST", "API_KEY", "KEY_FILE", "CA_CERT", "INSECURE", "SSH", "SSH_PORT", "SSH_KEY",
            "SSH_OPTIONS")


def read_env_file(path):
    """KEY=VALUE lines of a .env file: # comments, blank lines, 'export ' and quotes allowed."""
    out = {}
    with open(path, encoding="utf-8-sig") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].lstrip()
            key, eq, val = line.partition("=")
            key, val = key.strip(), val.strip()
            if not eq or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                raise SystemExit(f"{path} line {n}: expected KEY=VALUE")
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "'\"":
                val = val[1:-1]
            else:
                val = re.sub(r"\s+#.*$", "", val)
            out[key] = val
    return out


def apply_env(args):
    """Fill options not given on the command line from the environment and the .env file.
    Order: command line, then environment variables, then the file. With --profile NAME,
    PFSENSE_<NAME>_<KEY> is used first, then PFSENSE_<KEY>."""
    path = getattr(args, "env_file", None)
    given = path is not None
    path = path or ".env"
    fileenv = {}
    if os.path.isfile(path):
        fileenv = read_env_file(path)
    elif given:
        raise SystemExit(f"--env-file {path}: no such file")
    prof = (getattr(args, "profile", None) or "").upper().replace("-", "_")

    def get(key):
        names = ([f"PFSENSE_{prof}_{key}"] if prof else []) + [f"PFSENSE_{key}"]
        for n in names:
            if n in os.environ:
                return os.environ[n]
            if n in fileenv:
                return fileenv[n]
        return None
    if prof and not any(f"PFSENSE_{prof}_{k}" in os.environ or f"PFSENSE_{prof}_{k}" in fileenv
                        for k in ENV_KEYS):
        raise SystemExit(f"--profile {args.profile}: no PFSENSE_{prof}_* settings found")

    def yes(x):
        return (x or "").strip().lower() in ("1", "yes", "true", "on")
    if not args.host:
        args.host = get("HOST")
    args.api_key = get("API_KEY")
    if not args.key_file and get("KEY_FILE"):
        args.key_file = os.path.expanduser(get("KEY_FILE"))
    if not args.ca_cert and get("CA_CERT"):
        args.ca_cert = os.path.expanduser(get("CA_CERT"))
    if not args.insecure and yes(get("INSECURE")):
        args.insecure = True
    ssh = get("SSH")
    if args.ssh is None and ssh and ssh.strip().lower() not in ("0", "no", "false", "off"):
        args.ssh = "" if yes(ssh) else ssh.strip()
    if args.ssh_port is None and get("SSH_PORT"):
        args.ssh_port = int(get("SSH_PORT"))
    if not args.ssh_key and get("SSH_KEY"):
        args.ssh_key = os.path.expanduser(get("SSH_KEY"))
    if not args.ssh_option and get("SSH_OPTIONS"):
        args.ssh_option = [o.strip() for o in re.split(r"[;,]", get("SSH_OPTIONS")) if o.strip()]


def connect(args, tool):
    """Build a Backend from common command-line arguments (and the .env file)."""
    if args.mock:
        api = MockAPI(args.mock_state, honor_placement=not args.mock_no_placement)
        return Backend(api, "mock" if not args.mock_state else "mock-" + os.path.basename(args.mock_state))
    apply_env(args)
    if not args.host:
        raise SystemExit("--host is required (or PFSENSE_HOST in .env, or --mock)")
    key = args.api_key
    if args.key_file:
        with open(args.key_file, encoding="utf-8") as f:
            key = f.read().strip()
    if not key:
        key = getpass.getpass(f"API key for {args.host}: ")
    verify = False if args.insecure else (args.ca_cert or True)
    ssh = None
    if args.ssh is not None:
        target = args.ssh or "admin@" + args.host.rsplit(":", 1)[0].strip("[]")
        if "@" not in target:
            target = "admin@" + target
        ssh = SshRunner(ssh_argv(target, args.ssh_port, args.ssh_key, args.ssh_option or ()),
                        target)
        try:
            ssh.run("true", 20)
        except ApiError as e:
            raise SystemExit(f"SSH to {target} failed: {e}")
    return Backend(RestAPI(args.host, key, verify=verify), args.host, ssh=ssh)


def add_common_args(p):
    p.add_argument("--host", help="pfSense address, e.g. 192.168.1.1 (default: PFSENSE_HOST)")
    p.add_argument("--key-file", help="file holding your pfSense API key "
                   "(default: PFSENSE_KEY_FILE, PFSENSE_API_KEY, or a prompt)")
    p.add_argument("--env-file", metavar="FILE",
                   help="settings file of PFSENSE_* lines (default: .env in this folder)")
    p.add_argument("--profile", metavar="NAME",
                   help="use the PFSENSE_<NAME>_* settings, for files that list several firewalls")
    p.add_argument("--ca-cert", help="CA or certificate file to verify the firewall's HTTPS")
    p.add_argument("--insecure", action="store_true",
                   help="do not verify the firewall's HTTPS certificate (self-signed)")
    p.add_argument("--ssh", nargs="?", const="", metavar="[USER@]HOST",
                   help="also connect over SSH (default admin@<--host>) for shell commands, "
                        "logs and live log streaming")
    p.add_argument("--ssh-port", type=int, help="SSH port (default 22)")
    p.add_argument("--ssh-key", help="SSH private key file")
    p.add_argument("--ssh-option", action="append", metavar="OPTION",
                   help="extra ssh -o option, e.g. UserKnownHostsFile=FILE (repeatable)")
    p.add_argument("--mock", action="store_true", help="use a built-in lab firewall, no network")
    p.add_argument("--mock-state", help="with --mock: keep the lab firewall in this JSON file")
    p.add_argument("--mock-no-placement", action="store_true", help=argparse_suppress())


def argparse_suppress():
    import argparse
    return argparse.SUPPRESS
