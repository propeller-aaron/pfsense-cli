# pfsense-cli

Vendor-style command lines for pfSense, so people who know Cisco IOS or Palo Alto
PAN-OS can manage a pfSense firewall with the commands they already know.

| Script | Feels like |
|---|---|
| `ios_pfsense.py` | Cisco IOS / Packet Tracer: `enable`, `conf t`, `sh ip int br`, `?`, Tab, `do`, `\| include` |
| `panos_pfsense.py` | PAN-OS: `configure`, `set` / `delete` / `edit` / `move`, `commit`, `run`, `[edit ...]` levels |

Both use `pfsense_core.py` (pfSense REST API, staging, commit, rollback, audit log).

> **Status: early.** Tested against the built-in mock firewall
> (`python -m unittest discover -s tests`) and end to end on a real **pfSense CE 2.9.2**
> with REST API v2 (commit, confirm, rule placement, reorder, rollback). Not yet run
> on pfSense Plus. The tools still check rule order after every commit.

## Requirements

- Python 3.9+ and `requests` (`pip install requests`)
- pfSense with the [pfSense REST API package](https://github.com/jaredhendrickson13/pfsense-api) (API v2)
- One pfSense user and API key **per person**, so pfSense's own logs show who did what

## Quick start

Try it with no firewall (a built-in lab firewall):

```
python ios_pfsense.py --mock
python panos_pfsense.py --mock
```

On a firewall:

```
set PFSENSE_API_KEY=...            (Windows; export on Linux/macOS)
python ios_pfsense.py --host 192.168.1.1 --insecure
```

| Option | Meaning |
|---|---|
| `--host` | Firewall address |
| `--key-file` | File holding your API key (default: `PFSENSE_API_KEY`, else a prompt) |
| `--ca-cert` | Verify the firewall's HTTPS certificate with this file |
| `--insecure` | Skip the certificate check (pfSense's default certificate is self-signed) |
| `--mock`, `--mock-state FILE` | Use the lab firewall, optionally saved to a file between runs |

## How changes work (both scripts)

1. **Staged, not live.** Commands build up pending changes. Nothing touches pfSense until you commit.
2. **See before you commit.** `show pending` (IOS) or `run show config diff` (PAN) lists your
   commands *and* the exact pfSense changes they will make.
3. **Commit.** Route and service changes commit directly. Anything touching **firewall rules
   or interfaces** must use `commit confirmed <minutes>`: it rolls back by itself unless you
   confirm in time (`configure confirm` in IOS, `run request commit confirm` in PAN).
   Quitting with an unconfirmed commit offers to keep it or roll it back.
4. **Undo.** `rollback` (IOS) or `request commit rollback` (PAN) undoes the last commit.
5. **Records.** Each commit is journaled in `~/.pfsense-cli/journal-<firewall>.json` and
   logged in `~/.pfsense-cli/audit.log`.

If a commit fails partway, the part already applied is undone.

**Limit of commit confirmed:** the rollback timer runs on your computer. If a change cuts
the path between your computer and the firewall, the rollback cannot reach it either.
Test risky changes on a lab firewall, and work from a path the change does not touch.

## How the vendor ideas map onto pfSense

pfSense filters traffic **as it enters an interface**, first match wins, and each interface
has its own rule list. Both scripts put their rules **at the top** of that list and finish
with a deny-all, matching vendor behaviour. Rules made in the pfSense GUI stay below and stop
matching on that interface; the commit summary warns you when that happens.

Rules created by these tools are tagged in their description (`[ext-acl WEB 10]`,
`[pan ALLOW-WEB 1]`) so the tools can read them back. Don't edit those tags in the GUI.
The two scripts won't manage the same interface.

### IOS (`ios_pfsense.py`)

| IOS | pfSense |
|---|---|
| `show ip interface brief`, `show interfaces [name]` | Interface status |
| `show ip route [static\|connected]` | Interface networks and static routes (not the live kernel table) |
| `show access-lists [name]` | Managed ACLs, plus the GUI rules on each interface (read-only) |
| `show running-config` | Interfaces, routes and ACLs rebuilt in IOS form |
| `interface <name>` | A pfSense interface, by name (`LAN`), id (`opt1`) or port (`igb1`) |
| `shutdown` / `no shutdown` | Interface enable |
| `ip address A.B.C.D M.M.M.M` | Static IPv4 address (static interfaces only) |
| `ip route NET MASK NEXTHOP [name X]` | Static route. A gateway is created for a new next hop; a pfSense gateway name also works |
| `access-list 1-99` / `100-199`, `ip access-list standard\|extended NAME` | A list of rules, created when applied |
| `ip access-group NAME in` | Puts the ACL's rules at the top of that interface, then an implicit deny |
| `permit\|deny ip\|tcp\|udp\|icmp SRC [port] DST [port] [log]` | One pass/block rule. `any`, `host`, `A.B.C.D wildcard`, `object-group ALIAS`; `eq`/`gt`/`lt`/`range` |
| `remark TEXT` | Description of the next entry |
| `commit`, `write memory`, `copy run start` | Commit |
| `commit confirmed N` + `configure confirm` | Commit with automatic rollback |
| `rollback`, `show commits`, `show pending`, `clear pending` | Undo, history, staged changes, discard |

System settings (staged like everything else, undone by `rollback`):

| IOS | pfSense |
|---|---|
| `hostname NAME` | System > General: hostname |
| `ip domain-name X`, `ip domain name X` | System > General: domain |
| `ip name-server A.B.C.D [...]`, `no ip name-server [A.B.C.D]` | System > General: DNS servers (up to 4) |
| `clock timezone MST -7`, `clock timezone America/Denver` | Time zone. Whole-hour offsets become `Etc/GMT±N`; use a named zone for daylight saving |
| `ntp server HOST [prefer]`, `no ntp server HOST` | Services > NTP time servers |
| `logging host HOST`, `logging A.B.C.D` | Status > System Logs > Settings: remote syslog (up to 3 servers, all logs) |

Exec commands and views (read-only, or local to this computer):

| IOS | What it does |
|---|---|
| `ping HOST [repeat N] [source IP\|INTERFACE]` | Ping from the firewall (Diagnostics > Ping), shown as `!!!!!` |
| `traceroute HOST` | ICMP traceroute from the firewall, up to 15 hops |
| `show version`, `show hardware`, `show inventory`, `show environment` | Version, uptime, platform, CPU, serial, temperature |
| `show processes [cpu]`, `show memory` | CPU and memory use, and pfSense services with their state |
| `show arp`, `show ip arp` | The firewall's ARP table |
| `show hosts` | Domain, DNS servers and DNS Resolver host overrides |
| `show ntp associations`, `show ntp status` | Live NTP peers and sync state from the firewall |
| `show logging` | Remote syslog settings and the last 100 system log lines |
| `show archive` | pfSense configuration history (every change, from any source) |
| `show archive log config all`, `show archive config rollback timer` | Commits made with this CLI; a pending `commit confirmed` |
| `show protocols`, `show clock [detail]`, `show users`, `where`, `systat`, `show tech-support` | As on IOS |
| `configure revert now` | Roll back a pending `commit confirmed` at once |
| `copy running-config file:PATH`, `write terminal` | Save or print the IOS-style configuration |
| `reload` | Reboot the firewall (asks first) |
| `terminal length N\|0`, `terminal width N`, `terminal history size N`, `show terminal` | Paging (`--More--`) and history for this session |
| `line vty 0 4` / `line console 0`: `exec-timeout M [S]`, `length`, `width`, `history size` | The same, saved in `~/.pfsense-cli/ios-prefs.json` |
| `alias exec NAME COMMAND`, `show aliases` | Command aliases, saved on this computer (`h`, `lo`, `p`, `s`, `w` built in) |
| `\| include\|exclude\|begin\|section\|count REGEX`, `\| redirect\|append\|tee FILE` | Output filters |
| `help`, `?`, Tab | Help and completion |

Not supported (rejected with a reason): `ip access-group ... out` (use `in` on the source
interface), `description` (pfSense interfaces have no description field), non-contiguous
wildcards, NAT, DHCP, VPN. Commands from the IOS Configuration Fundamentals reference that
have no pfSense equivalent (`boot`, `config-register`, `banner`, `service`, `dir`, `erase`,
`write erase`, `configure replace`, `clock set`, `debug` and similar) answer with the reason
instead of "Invalid input".

### PAN-OS (`panos_pfsense.py`)

| PAN-OS | pfSense |
|---|---|
| Zone | A pfSense interface (`LAN`, `WAN`, ...) |
| Address object | A pfSense host/network alias |
| `set service NAME protocol tcp\|udp port N[-M]` | A pfSense port alias (description `[pan-svc tcp]`) |
| `set rulebase security rules R from Z to Z source .. destination .. service .. action ..` | One pfSense rule per from-zone x source x destination x service, at the top of the from-zone's interface |
| `to <zone>` with `destination any` | Destination = that zone's network |
| `action allow` / `deny`, `drop` / `reset-*` | pass / block / reject |
| `move`, `rename`, `delete`, `edit`, `up`, `top` | As in PAN-OS |
| interzone-default deny | A block rule after the managed rules on every zone with rules |
| `set network virtual-router default routing-table ip static-route R destination X nexthop ip-address Y` | Static route (named by its description) |
| `set network interface ethernet IF layer3 ip X/N`, `link-state down` | Interface address, enable |
| `commit [description ..]`, `commit confirmed N`, `run request commit confirm` | Commit, commit with automatic rollback |
| `show interface all`, `show routing route`, `show running security-policy`, `show config running\|candidate\|diff`, `show jobs all` | Status and config views |
| `set cli config-output-format set` | `show` in set-command format |

Setting a single value on a list (`source 10.1.1.1`) adds it; `[ a b ]` replaces the list.

Not supported: App-ID (`application` must be `any`; `application-default` matches any
port), `from any`, NAT, decryption, user-ID, profiles.

## Tests

```
python -m unittest discover -s tests
```
