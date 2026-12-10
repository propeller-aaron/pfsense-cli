# pfsense-cli

Vendor-style command lines for pfSense, so people who know Cisco IOS or
Palo Alto PAN-OS can manage a pfSense firewall with the commands they already know.

- `ios_pfsense.py`: Packet Tracer-style Cisco IOS CLI (modes, `?` help, Tab
  completion, abbreviations like `sh ip int br`, `| include`).
- `panos_pfsense.py`: PAN-OS-style CLI (`configure`, `set`/`delete`/`edit`,
  `commit`). *In progress.*
- `pfsense_core.py`: the shared engine (pfSense REST API, staging, commit,
  rollback, audit log).

**Status: early work in progress. Test it against a lab pfSense, not production.**

## Requirements

- Python 3.9+ and `requests`
- pfSense with the [pfSense REST API package](https://github.com/jaredhendrickson13/pfsense-api)
  (API v2), and one API key per person

## Try it without a firewall

```
python ios_pfsense.py --mock
```

## Use it on a firewall

```
set PFSENSE_API_KEY=...        (or --key-file, or you are prompted)
python ios_pfsense.py --host 192.168.1.1 --insecure
```

`--insecure` skips HTTPS certificate checks for the default self-signed
certificate; use `--ca-cert` when you can.

## How changes work

Commands are staged, not applied as you type. `show pending` lists them and the
pfSense changes they will make. `commit` applies routes; anything that touches
firewall rules or interfaces needs `commit confirmed <minutes>`, which rolls back
by itself unless you type `configure confirm` in time. `rollback` undoes the
last commit. Every commit is logged to `~/.pfsense-cli/audit.log`.

Full documentation and the IOS-to-pfSense command map are coming.
