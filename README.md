<p align="center"><img src="docs/logo.png" alt="pfsense-cli logo" width="280"></p>

# pfsense-cli

Vendor-style command lines for pfSense, so people who know Cisco IOS or Palo Alto
PAN-OS can manage a pfSense firewall with the commands they already know.

<p align="center"><img src="docs/overview.png" alt="Cisco IOS-style and PAN-OS-style command lines, both driving one pfSense firewall" width="720"></p>

<p align="center"><sub>The scripts speak Cisco IOS and PAN-OS command syntax; the only device
they manage is pfSense. They do not connect to Cisco or Palo Alto equipment.</sub></p>

> **A learning and practice tool, not a production firewall.** These scripts imitate the
> IOS and PAN-OS command lines on top of pfSense so you can learn and practise vendor
> commands without the vendor's hardware. They are not Cisco or Palo Alto products, do not
> give pfSense those products' features (App-ID, threat prevention, User-ID, support,
> certifications and so on), and are not meant to replace a real firewall or to manage
> production networks. Use them on lab and practice firewalls. Provided as is, with no
> warranty; you are responsible for what you change with them.

| Script | Feels like |
|---|---|
| `ios_pfsense.py` | Cisco IOS / Packet Tracer: `enable`, `conf t`, `sh ip int br`, `?`, Tab, `do`, `\| include` |
| `panos_pfsense.py` | PAN-OS: `configure`, `set` / `delete` / `edit` / `move`, `commit`, `run`, `[edit ...]` levels |

Both use `pfsense_core.py` (pfSense REST API, change journal, undo, audit log).

The aim is to behave like the real devices, so a Cisco or Palo Alto admin can work as they
are used to: the same commands, the same output layouts (`show version`, `show ip route`,
`show session all`, `show log traffic` look as they do on the device), and the same way of
applying changes. Commands that have no pfSense equivalent answer with the reason instead of
"Invalid input".

> **Status: early.** Tested against the built-in mock firewall
> (`python -m unittest discover -s tests`) and end to end on a real **pfSense CE 2.9.2**
> with REST API v2, over REST and over SSH, including a live attack-and-response drill
> (port scan, held connection, block, session kill, revert). Not yet run on pfSense Plus
> or OPNsense. Open work is listed in [TODO.md](TODO.md).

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

On a firewall, put the connection settings in a `.env` file in the folder you run the
scripts from (copy [.env.example](.env.example)):

```
PFSENSE_HOST=192.168.1.1
PFSENSE_KEY_FILE=~/.pfsense-cli/fw.key
PFSENSE_INSECURE=yes
```

then just run `python ios_pfsense.py` or `python panos_pfsense.py`. Or give everything on the
command line:

```
python ios_pfsense.py --host 192.168.1.1 --key-file fw.key --insecure
```

Command-line options win over environment variables, which win over `.env`. The settings
are `PFSENSE_HOST`, `PFSENSE_API_KEY` (or `PFSENSE_KEY_FILE`), `PFSENSE_CA_CERT`,
`PFSENSE_INSECURE`, `PFSENSE_SSH` (`yes` or `USER@HOST`), `PFSENSE_SSH_PORT`,
`PFSENSE_SSH_KEY` and `PFSENSE_SSH_OPTIONS` (separated by `;`). For several firewalls in
one file, name each one (`PFSENSE_EDGE_HOST=...`, `PFSENSE_EDGE_KEY_FILE=...`) and pick it
with `--profile edge`; anything a profile leaves out comes from the plain `PFSENSE_*`
lines. `.env` is in `.gitignore`; keep it out of any repository.

| Option | Meaning |
|---|---|
| `--host` | Firewall address (default `PFSENSE_HOST`) |
| `--key-file` | File holding your API key (default `PFSENSE_KEY_FILE`, `PFSENSE_API_KEY`, else a prompt) |
| `--env-file FILE` | Read settings from this file instead of `.env` |
| `--profile NAME` | Use the `PFSENSE_<NAME>_*` settings |
| `--ca-cert` | Verify the firewall's HTTPS certificate with this file |
| `--insecure` | Skip the certificate check (pfSense's default certificate is self-signed) |
| `--mock`, `--mock-state FILE` | Use the lab firewall, optionally saved to a file between runs |
| `--ssh [USER@HOST]` | Optional: also connect over SSH (default `admin@<--host>`) |
| `--ssh-port`, `--ssh-key FILE`, `--ssh-option OPT` | SSH port, private key, extra `ssh -o` options |

### SSH (optional)

The REST API stays the main connection and is all you need. With `--ssh`, the scripts also
open one SSH session to the firewall and use it for shell-level work: killing connections,
rule counters, reading logs, NTP and neighbour tables, traceroute. `terminal monitor` (IOS)
then streams the logs as pfSense writes them instead of checking every 3 seconds.
Configuration still goes through the REST API. If the SSH session fails, the scripts say so
and carry on over the REST API.

SSH needs the system `ssh` client (built into Windows 10+, macOS and Linux), SSH enabled on
pfSense (System > Advanced > Admin Access, ideally "Public Key Only"), and your public key
on a pfSense account that can run shell commands as root (such as `admin`):

```
python ios_pfsense.py --host 192.168.1.1 --insecure --ssh --ssh-key ~/.ssh/pfsense_ed25519
```

## How changes work

Each script follows its vendor:

**IOS: every configuration line takes effect when you press Enter**, as on a router. The
IOS safety nets work as usual:

| IOS | What it does |
|---|---|
| `configure terminal revert timer N` | Start a timer; when it runs out, every change made since is undone |
| `configure confirm` | Keep the changes and stop the timer |
| `configure revert now`, `configure revert timer N` | Undo now; reset the timer |
| `show archive config rollback timer` | Time left and changes made since the timer started |
| `write memory`, `copy running-config startup-config` | Mark the current configuration as startup-config |
| `show startup-config` | Lists the changes made since the last `write memory` |
| `configure replace nvram:startup-config [force]` | Undo every change made since the last `write memory` |
| `show archive log config all` | Every change made with these tools |

Ending the session while a revert timer runs asks whether to keep the changes (a router
would revert when the timer ran out; this program cannot outlive the session).

**PAN-OS: changes go into a candidate configuration and take effect on `commit`**, which runs
as a numbered job with a progress line. `run show config diff` shows what will change,
`revert config` discards the candidate, `show jobs all` lists the commit jobs, and
`load config version <job>` followed by `commit` returns the firewall to how it was after
that job.

Both: each change is journaled in `~/.pfsense-cli/journal-<firewall>.json` and logged in
`~/.pfsense-cli/audit.log`. If a change fails partway, the part already applied is undone.
A new deny or block entry also ends the open connections it matches, as IOS (which
filters every packet) and PAN-OS (session rematch) do; pfSense would otherwise keep those
connections alive.

**Limit:** the revert timer runs on your computer. If a change cuts the path between your
computer and the firewall, the revert cannot reach it either. Test risky changes on a lab
firewall, and work from a path the change does not touch.

## How the vendor ideas map onto pfSense

pfSense filters traffic **as it enters an interface**, first match wins, and each interface
has its own rule list. Both scripts put their rules **at the top** of that list and finish
with a deny-all, matching vendor behaviour. Rules made in the pfSense GUI stay below and stop
matching on that interface, just as applying a new access-group replaces the old one on a
router:

- IOS shows the GUI rules of each interface as a read-only access list named
  `pfSense_<interface>` (`show access-lists`); names starting with `pfSense_` are reserved.
  Binding your own ACL to the interface replaces it, silently, as on IOS.
- PAN-OS lists GUI rules in `show running security-policy` under their pfSense
  description. A commit that puts interzone-default above them prints the usual
  `Warning: vsys1: Security Policy: Rule 'interzone-default' shadows rule '...'`, and the
  shadowed rules are listed after interzone-default.

Rules created by these tools are tagged in their description (`[ext-acl WEB 10]`,
`[pan ALLOW-WEB 1]`) so the tools can read them back. Don't edit those tags in the GUI.
The two scripts won't manage the same interface.

### IOS (`ios_pfsense.py`)

| IOS | pfSense |
|---|---|
| `show ip interface brief`, `show interfaces [name]` | Interface status |
| `show ip route [static\|connected]` | Interface networks and static routes (not the live kernel table) |
| `show access-lists [name]` | Managed ACLs with `(N matches)` from pf's counters, plus each interface's GUI rules as `pfSense_<interface>` |
| `show running-config` | Interfaces (with `description pfSense <id> (<port>)`), routes, ACLs, logging, NTP and line settings in IOS form |
| `interface <name>` | A pfSense interface, by name (`LAN`), id (`opt1`) or port (`igb1`) |
| `shutdown` / `no shutdown` | Interface enable |
| `ip address A.B.C.D M.M.M.M` | Static IPv4 address (static interfaces only) |
| `ip route NET MASK NEXTHOP [name X]` | Static route. A gateway is created for a new next hop; a pfSense gateway name also works |
| `access-list 1-99` / `100-199`, `ip access-list standard\|extended NAME` | A list of rules, created when applied |
| `ip access-group NAME in` | Puts the ACL's rules at the top of that interface, then an implicit deny |
| `permit\|deny ip\|tcp\|udp\|icmp SRC [port] DST [port] [log]` | One pass/block rule. `any`, `host`, `A.B.C.D wildcard`, `object-group ALIAS`; `eq`/`gt`/`lt`/`range` |
| `remark TEXT` | Description of the next entry |

System settings:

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
| `show version`, `show hardware`, `show inventory`, `show environment` | Version, uptime, platform, CPU, serial, temperature, in the IOS layouts |
| `show processes [cpu]`, `show memory` | CPU utilization line and the firewall's process table; physical memory in the Processor pool layout |
| `show arp`, `show ip arp` | The firewall's ARP table |
| `show hosts` | Domain, DNS servers and DNS Resolver host overrides |
| `show ntp associations`, `show ntp status` | Live NTP peers and sync state from the firewall |
| `show logging` | The IOS logging header (buffer, trap, remote hosts), then the system log as `%SYS-<severity>-<PROCESS>` lines and firewall log entries as `%SEC-6-IPACCESSLOGP`, in time order |
| `show archive` | pfSense configuration history as `config-history:N` archives |
| `show archive log config all` | Changes made with these tools and pfSense's own history (GUI, API), oldest first |
| `show ip inspect sessions [detail]` | The state table as `Session N (src:port)=>(dst:port) proto SIS_OPEN` |
| `show protocols`, `show clock [detail]`, `show users`, `where`, `systat`, `show tech-support` | As on IOS |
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
`write erase`, `clock set`, `debug` and similar) answer with the reason instead of
"Invalid input".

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
| `commit [description ..]`, `revert config`, `load config version N`, `check pending-changes` | Commit the candidate, discard it, return to an earlier job, list what is uncommitted |
| `set address N ip-netmask\|ip-range\|fqdn V`, `set address-group N static [ .. ]`, `set service-group N members [ .. ]` | pfSense aliases (address groups nest aliases) |
| `set rulebase nat rules N from Z to Z source .. destination .. service .. source-translation dynamic-ip-and-port interface-address interface IF` | Outbound NAT mapping (outbound NAT mode becomes hybrid) |
| `... source-translation static-ip translated-address IP`, `... destination-translation translated-address IP [translated-port P]` | 1:1-style outbound mapping; port forward |
| `set deviceconfig system hostname\|domain\|timezone X`, `dns-setting servers primary\|secondary IP`, `ntp-servers primary-ntp-server\|secondary-ntp-server ntp-server-address X` | System > General, NTP |
| `set shared log-settings syslog P server S server ADDR` | Remote syslog |
| `set network dns-proxy P static-entries E domain FQDN address [ IP ]` | DNS Resolver host override |
| `set network dhcp interface IF server ip-pool\|mode\|option ...\|reserved IP mac MAC` | DHCP server range, options and static mappings |
| `save config to FILE`, `load config from FILE` | Set-format file on this computer |
| `show interface all\|NAME`, `show routing route`, `show running security-policy`, `show config running\|candidate\|diff`, `show jobs all` | Status and config views. The security policy includes the GUI rules and interzone-default; the NAT policy includes GUI port forwards |
| `show log traffic [query]`, `show log system`, `show log config` | Firewall log (newest first, three lines per entry as on PAN-OS), system log with severities, configuration history |
| `show session all`, `show session id N`, `show session info` | The pf state table in PAN-OS form (application guessed from the port, zones from interface networks) |
| `set cli config-output-format set` | `show` in set-command format |
| `show system info\|resources\|environmentals\|disk-space\|services\|software status` | Version, uptime, CPU, memory, temperature, disk, services |
| `show arp all`, `show mac all`, `show neighbor interface all`, `show ntp` | ARP, IPv6 neighbours, NTP peers |
| `show running nat-policy`, `show dns-proxy static-entries`, `show dhcp server lease\|settings` | NAT, DNS and DHCP state |
| `show high-availability state`, `show vpn ike-sa\|ipsec-sa\|flow`, `show routing summary`, `show counter global` | CARP, IPsec, routes; pf's counters under the PAN-OS names (`pkt_recv`, `session_allocated`, `flow_policy_deny`, ...) |
| `ping [count N] [source X] host H`, `traceroute [source X] host H` | From the firewall, in the Linux layout PAN-OS prints (traceroute up to 30 hops) |
| `test security-policy-match from Z to Z source IP destination IP protocol N destination-port P`, `test routing fib-lookup virtual-router default ip IP` | Which rule or route matches |
| `request restart system`, `request shutdown system`, `request tech-support dump` | Reboot, halt (ask first), system summary |
| `set cli pager on\|off`, `set cli terminal height\|width N` | Paging |

Setting a single value on a list (`source 10.1.1.1`) adds it; `[ a b ]` replaces the list.

For destination NAT, write the security rule for the translated (internal) address:
pfSense filters after the port forward. NAT rules can be moved only to `top` or `bottom`.

Not supported: App-ID (`application` must be `any`; `application-default` matches any
port), `from any`, decryption, User-ID, security profiles, Panorama, GlobalProtect,
`commit confirmed` (a Junos command, not PAN-OS). Commands from the PAN-OS CLI reference
with no pfSense equivalent answer with the reason.

## Where the output comes from

The layouts are the vendors'; the values are pfSense's. Fields pfSense has no notion of are
filled the way an unlicensed or plain device shows them (`app-version: 0`, `src user:
unknown`, `HA not enabled`, `Configuration register is 0x2102`). Some commands read the
firewall through its shell (`ps`, `df`, `sysctl`, `pfctl`, `date`, `ntpq`, `ndp`): over
SSH when connected, otherwise through the REST API's command prompt. Times in logs and
history are the firewall's own.

## Monitoring and incident response

Both scripts read pfSense's filter log, state table and pf rule counters, and respond with
the vendor's own commands. Rules need logging for their matches to appear in the log (`log`
on an IOS entry; PAN-OS rules log by default). pfSense's own default deny always logs.

| Task | IOS | PAN-OS |
|---|---|---|
| Watch the log live | `terminal monitor` / `terminal no monitor` | (re-run `show log traffic`) |
| Read the log | `show logging \| include 203.0.113.9` | `show log traffic src in 203.0.113.9`, `dst in`, `sport equal`, `dport equal`, `action equal deny`, `rule equal NAME` (fields can be combined) |
| Who changed what | `show archive log config all` | `show log config`, `show log system` |
| Rule hit counts | `show ip access-lists` (`(N matches)`), `clear ip access-list counters` | `show counter global` |
| Open connections | `show ip inspect sessions [detail]` | `show session all`, `show session id N`, `show session info` |
| Kill connections | `clear ip inspect session N` | `clear session id N`, `clear session all filter source IP [destination IP]`, `clear session all` |
| Block an attacker | `ip access-list extended OUTSIDE_IN` then `5 deny ip host 203.0.113.9 any log` (applies at once and ends its open connections) | `set address ATTACKER ip-netmask 203.0.113.9`, a deny rule, `move ... top`, `commit` (ends its open connections) |
| Check a rule | `show ip access-lists NAME` | `test security-policy-match ...` |
| Undo | `configure revert now`, `configure replace nvram:startup-config` | `load config version N`, `commit` |

Keep the scoring engine and your own management path out of any deny entry, and keep ICMP
working if the rules of your event require it.

## Tests

```
python -m unittest discover -s tests
```
