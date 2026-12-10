# TODO (hand-off notes)

State at hand-off: all 21 tests pass (`python -m unittest discover -s tests`). Both CLIs'
outputs were reworked to match real Cisco IOS and PAN-OS layouts, and connection settings
can come from a `.env` file (see README and `.env.example`).

## Ground rules (from the project owner)

- Stay inside real vendor command syntax and output layouts. Do not invent commands or
  pfSense-flavoured messages; if pfSense can't do something, reject it as the device would.
- IOS applies each config line at once (`configure terminal revert timer` / `configure
  confirm` are the safety net). PAN-OS keeps a candidate config and `commit`.
- REST API is the default connection; SSH (`--ssh` / `PFSENSE_SSH`) stays opt-in.
- Never commit secrets (`.env`, `*.key`, config backups). Keep site-specific addresses and
  names out of the repo; use RFC 5737 / RFC 1918 example addresses.
- Edit files keeping their line endings: `ios_pfsense.py` is LF; `pfsense_core.py`,
  `panos_pfsense.py`, `README.md` and `tests/test_cli.py` are CRLF.

## Still to do

1. Output review, remaining commands: `show tech-support` (IOS and PAN), `show
   debugging`, `show startup-config`, `show protocols`, `show arp` (IOS), PAN `show
   config diff`, `show jobs id`, `netstat` (still raw FreeBSD output), `show vpn flow`,
   and the IOS/PAN error messages raised from `CliError` (many are explanatory English;
   compare with real `% Invalid input...` / `Invalid syntax.` wording).
2. IOS `show processes cpu` and `show memory` return empty/zero on the mock: the mock
   now answers `ps`, `sysctl -n hw.physmem`, `df -h`, `date`, `pfctl -si`, `ndp -an`;
   check the IOS `ps` column format matches the mock (`ps -axo pid,time,pcpu,rss,comm`).
3. PAN `show running security-policy` shows IPv6 GUI rules with `<ZONE>-net` names; an
   IPv6 prefix would be more faithful.
4. Add tests for the new formats (show session all/id, show counter global, show log
   system/config, show interface, show routing route, IOS show version/interfaces/
   logging/archive) so later edits don't drift.
5. README: refresh any example output blocks to the new layouts.
6. Later, by request only: OPNsense support; an ASA/FTD-style CLI.
