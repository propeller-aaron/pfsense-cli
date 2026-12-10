"""End-to-end tests against the built-in mock firewall.

    python -m unittest discover -s tests
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import pfsense_core as core  # noqa: E402


class Session:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="pfsense-cli-test-")
        self.state = os.path.join(self.dir, "lab.json")
        self.env = dict(os.environ, HOME=self.dir, USERPROFILE=self.dir)

    def run(self, script, lines, *extra):
        r = subprocess.run([sys.executable, os.path.join(ROOT, script), "--mock",
                            "--mock-state", self.state, *extra],
                           input="\n".join(lines) + "\n", capture_output=True, text=True,
                           env=self.env, timeout=60)
        if r.returncode != 0:
            raise AssertionError(r.stderr)
        return r.stdout

    def rules(self, iface):
        with open(self.state, encoding="utf-8") as f:
            db = json.load(f)
        return [r["descr"] for r in db["rules"] if iface in r["interface"]]


def db_of(s):
    with open(s.state, encoding="utf-8") as f:
        return json.load(f)


class IosTests(unittest.TestCase):
    def test_system_settings_diagnostics_and_line(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "terminal length 0", "ping 192.168.10.50 repeat 3", "ping 192.0.2.1 repeat 2",
            "traceroute 8.8.8.8", "en", "write memory", "show arp", "show ntp status",
            "show logging",
            "conf t", "hostname edge-fw", "ip domain-name example.net", "ip name-server 8.8.8.8",
            "ntp server 192.0.2.10 prefer", "logging host 192.168.10.60",
            "clock timezone MST -7", "banner motd hello", "line vty 0 4", "exec-timeout 15 0",
            "exit", "alias exec sib show ip interface brief", "end",
            "show running-config", "sib", "dir", "commit", "exit"])
        self.assertIn("!!!", out)
        self.assertIn("Success rate is 0 percent (0/2)", out)
        self.assertIn("  2 8.8.8.8", out)
        self.assertIn("0200.0000.1050", out)
        self.assertIn("Clock is synchronized, stratum 2", out)
        self.assertIn("Accepted publickey", out)
        self.assertIn("Not available on pfSense", out)
        self.assertIn("edge-fw(config)#", out)   # applied at once, as on IOS
        self.assertIn("% Invalid input detected", out)   # there is no 'commit' on IOS
        for line in ("hostname edge-fw", "clock timezone Etc/GMT+7", "ip domain name example.net",
                     "ip name-server 8.8.8.8", "logging host 192.168.10.60",
                     "ntp server 192.0.2.10 prefer", " exec-timeout 15 0",
                     "alias exec sib show ip interface brief"):
            self.assertIn(line, out)
        self.assertIn("WAN2                   unassigned", out)
        db = db_of(s)
        self.assertEqual(db["hostname"]["hostname"], "edge-fw")
        self.assertEqual(db["timezone"]["timezone"], "Etc/GMT+7")
        self.assertTrue(db["logsettings"]["enableremotelogging"])
        out = s.run("ios_pfsense.py", ["en", "show startup-config | include ^!   ",
                                       "configure replace nvram:startup-config", "y",
                                       "show run | include hostname", "exit"])
        self.assertIn("!   hostname edge-fw", out)
        self.assertIn("Rollback Done", out)
        self.assertIn("hostname lab-fw", out)
        db = db_of(s)
        self.assertEqual(db["dns"]["dnsserver"], ["1.1.1.1", "9.9.9.9"])
        self.assertFalse(db["logsettings"]["enableremotelogging"])
        self.assertEqual([t["timeserver"] for t in db["ntp"]], ["0.pool.ntp.org"])

    def test_acl_applies_at_once_and_revert_timer(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "configure terminal revert timer 5",
            "ip access-list extended WEB",
            "permit tcp any host 192.168.20.40 eq 443",
            "deny ip any any log",
            "exit", "int SERVERS", "ip access-group WEB in", "end",
            "show archive config rollback timer",
            "configure confirm", "show archive config rollback timer",
            "sh access-lists WEB", "exit"])
        self.assertIn("Rollback Confirmed Change", out)
        self.assertIn("Timer value: 4 min", out)
        self.assertIn("No Rollback Confirmed Change pending", out)
        self.assertIn("10 permit tcp any host 192.168.20.40 eq 443", out)
        self.assertEqual(s.rules("opt1")[:3], [
            "[ext-acl WEB 10]", "[ext-acl WEB 20]", "[ext-acl WEB deny-all] implicit deny"])

        out = s.run("ios_pfsense.py", [
            "en", "configure terminal revert timer 5", "int SERVERS", "no ip access-group WEB in",
            "end", "configure revert now", "exit"])
        self.assertIn("Rollback Done", out)
        self.assertEqual(s.rules("opt1")[:1], ["[ext-acl WEB 10]"])

    def test_abbreviations_help_and_errors(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "sh ip int br", "sh ?", "conf t", "ip rout 1.2.3.4",
            "ip ro 1.1.1.0 255.255.255.0 9.9.9.9", "do sh ip int br | inc LAN",
            "bogus", "end", "exit"])
        self.assertIn("Interface              IP-Address", out)
        self.assertIn("running-config", out)
        self.assertIn("% Incomplete command.", out)
        self.assertIn("is not on a connected network", out)
        self.assertIn("% Invalid input detected at '^' marker.", out)
        self.assertIn("LAN                    192.168.10.1", out)

    def test_routes(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "conf t", "ip route 10.50.0.0 255.255.0.0 192.168.20.5", "end",
            "sh ip route static", "exit"])
        self.assertIn("S        10.50.0.0/16 [1/0] via 192.168.20.5", out)
        self.assertIn("Gateway of last resort is", out)
        s.run("ios_pfsense.py", ["en", "conf t", "no ip route 10.50.0.0 255.255.0.0", "end",
                                 "exit"])
        names = [g["name"] for g in db_of(s)["gateways"]]
        self.assertNotIn("GW_192_168_20_5", names)

    def test_placement_not_supported_rolls_back(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "conf t", "access-list 101 permit tcp any any eq 443", "int LAN",
            "ip access-group 101 in", "end", "exit"],
            "--mock-no-placement")
        self.assertIn("did not keep the managed rules in order", out)
        self.assertEqual(s.rules("lan"), ["Default allow LAN to any rule"])

    def test_exit_with_revert_timer_reverts(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "configure terminal revert timer 1", "int LAN", "shutdown", "end",
            "exit", "n"])
        self.assertIn("Rollback Done", out)
        lan = [i for i in db_of(s)["interfaces"] if i["id"] == "lan"][0]
        self.assertTrue(lan["enable"])

    def test_monitor_and_respond(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "terminal length 0", "show logging | include SEC-6", "show ip inspect sessions",
            "show access-lists", "clear ip access-list counters", "clear ip inspect session 0",
            "show ip inspect sessions | include =>", "exit"])
        self.assertIn("%SEC-6-IPACCESSLOGP: list Allow_HTTPS_to_web_server permitted tcp "
                      "198.51.100.7(40000) -> 203.0.113.3(443), 1 packet", out)
        self.assertIn("denied tcp 198.51.100.66(51515) -> 203.0.113.3(22)", out)
        self.assertIn("Session 00000000 (192.168.10.50:50123)=>(192.168.20.40:443) https SIS_OPEN", out)
        self.assertIn("Extended IP access list pfSense_WAN", out)
        self.assertIn("matches)", out)
        self.assertEqual(db_of(s)["states"], [])
        self.assertEqual(set(db_of(s)["counters"].values()), {0})

    def test_deny_entry_ends_open_connections(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "conf t", "ip access-list extended SRV_IN", "deny ip host 192.168.10.50 any",
            "permit ip any any", "exit", "int LAN", "ip access-group SRV_IN in", "end", "exit"])
        self.assertNotIn("Ended", out)        # IOS drops the connections without a message
        self.assertEqual(db_of(s)["states"], [])


class PanTests(unittest.TestCase):
    def test_rules_service_route_commit(self):
        s = Session()
        out = s.run("panos_pfsense.py", [
            "configure",
            "set service tcp_ssh protocol tcp port 22",
            "set rulebase security rules ALLOW-WEB from LAN to SERVERS destination "
            "192.168.20.40 service service-https",
            "set rulebase security rules ALLOW-SSH from LAN to SERVERS source ADMIN_HOSTS "
            "service tcp_ssh",
            "move rulebase security rules ALLOW-SSH top",
            "set network virtual-router default routing-table ip static-route LAB "
            "destination 10.50.0.0/16 nexthop ip-address 192.168.20.5",
            "set rulebase security rules X application web-browsing",
            "commit confirmed 5",
            "commit",
            "exit", "show running security-policy", "show jobs all", "exit"])
        self.assertIn("App-ID is not available", out)
        self.assertIn("Invalid syntax.", out)          # PAN-OS has no 'commit confirmed'
        self.assertIn("Commit job 1 is in progress", out)
        self.assertIn("100%", out)
        self.assertIn("Configuration committed successfully", out)
        self.assertIn('"ALLOW-SSH; index: 1"', out)
        self.assertRegex(out, r"\s1\s+Commit\s+FIN\s+OK")
        self.assertIn("Rule 'interzone-default' shadows rule 'Default allow LAN to any rule'", out)
        self.assertEqual(s.rules("lan")[:3], [
            "[pan ALLOW-SSH 1] to:SERVERS", "[pan ALLOW-WEB 1] to:SERVERS",
            "[pan-default interzone] interzone-default deny"])

    def test_validation_and_edit(self):
        s = Session()
        out = s.run("panos_pfsense.py", [
            "configure", "edit rulebase security rules R1", "set action deny",
            "show", "top", "commit", "revert config", "exit"])
        self.assertIn("[edit rulebase security rules R1]", out)
        self.assertIn("action deny;", out)
        self.assertIn("'from' is not set", out)
        self.assertIn("Commit failed", out)
        self.assertIn("Discarded 1", out)

    def test_load_config_version(self):
        s = Session()
        out = s.run("panos_pfsense.py", [
            "configure", "set deviceconfig system hostname edge-fw", "commit",
            "set address WEB01 ip-netmask 192.168.20.40",
            "set rulebase security rules W from LAN to SERVERS destination WEB01 "
            "service service-https", "commit",
            "load config version 1", "check pending-changes", "commit",
            "exit", "show jobs all", "exit"])
        self.assertIn("Config loaded from version 1", out)
        self.assertIn("job 2: set address WEB01 ip-netmask 192.168.20.40", out)
        self.assertRegex(out, r"\s3\s+Commit\s+FIN\s+OK")
        db = db_of(s)
        self.assertEqual(db["hostname"]["hostname"], "edge-fw")
        self.assertFalse([a for a in db["aliases"] if a["name"] == "WEB01"])
        self.assertEqual(s.rules("lan"), ["Default allow LAN to any rule"])

    def test_objects_nat_dns_dhcp_system(self):
        s = Session()
        out = s.run("panos_pfsense.py", [
            "configure",
            "set deviceconfig system ntp-servers secondary-ntp-server ntp-server-address 192.0.2.10",
            "set shared log-settings syslog SIEM server s1 server 192.168.10.60",
            "set address WEB01 ip-netmask 192.168.20.40",
            "set address-group SRV static [ WEB01 ]",
            "set service tcp_8443 protocol tcp port 8443",
            "set service-group WEB_SVCS members [ service-https tcp_8443 ]",
            "set rulebase nat rules OUT from LAN to WAN source 192.168.10.0/24 "
            "source-translation dynamic-ip-and-port interface-address interface WAN",
            "set rulebase nat rules WEB-IN from WAN to WAN destination 203.0.113.2 service "
            "service-https destination-translation translated-address 192.168.20.40",
            "set network dns-proxy DP static-entries web domain www.lab.test address "
            "[ 192.168.20.40 ]",
            "set network dhcp interface LAN server reserved 192.168.10.50 mac 02:00:00:00:10:50",
            "set zone X", "commit", "exit",
            "show running nat-policy", "show dns-proxy static-entries", "exit"])
        self.assertIn("zones are pfSense interfaces already", out)
        self.assertIn("Configuration committed successfully", out)
        self.assertIn('"WEB-IN; index: 1"', out)
        self.assertIn('translate-to "src: ', out)
        self.assertEqual(db_of(s)["natmode"]["mode"], "hybrid")
        self.assertIn("www.lab.test", out)
        db = db_of(s)
        names = {a["name"] for a in db["aliases"]}
        self.assertTrue({"WEB01", "SRV", "tcp_8443", "WEB_SVCS"} <= names)
        self.assertEqual(db["logsettings"]["remoteserver"], "192.168.10.60")

    def test_monitor_and_respond(self):
        s = Session()
        out = s.run("panos_pfsense.py", [
            "set cli pager off",
            "show log traffic action equal deny",
            "show log traffic src in 198.51.100.0/24 dport equal 443",
            "show log traffic bogus",
            "show session all",
            "clear session all filter source 192.168.10.50",
            "show user ip-user-mapping all",
            "exit"])
        self.assertRegex(out, r"not-applicable\s+WAN\s+51515\s+198.51.100.66")
        self.assertRegex(out, r"interzone-default\s+deny\s+WAN\s+22\s+203.0.113.3")
        self.assertIn("Allow HTTPS to web", out)
        self.assertIn("Invalid syntax.", out)
        self.assertIn("192.168.10.50[50123]/LAN/6", out)
        self.assertIn("Number of sessions that match filter: 1", out)
        self.assertIn("pfSense has no User-ID", out)
        self.assertEqual(db_of(s)["states"], [])

    def test_deny_rule_ends_open_connections(self):
        s = Session()
        out = s.run("panos_pfsense.py", [
            "configure", "set rulebase security rules BLOCK from LAN to SERVERS source "
            "192.168.10.50 destination any action deny", "commit", "exit", "exit"])
        self.assertIn("Configuration committed successfully", out)
        self.assertEqual(db_of(s)["states"], [])


@unittest.skipUnless(shutil.which("sh"), "needs a POSIX sh to stand in for the firewall")
class SshTests(unittest.TestCase):
    def runner(self):
        # 'sh -c "exec sh" /bin/sh' reads commands from stdin, like ssh admin@fw /bin/sh
        return core.SshRunner(["sh", "-c", "exec sh"], "test")

    def test_runner_runs_commands_and_keeps_one_session(self):
        r = self.runner()
        self.assertEqual(r.run("echo hello"), "hello")
        self.assertEqual(r.run("echo err 1>&2; echo out"), "err\nout")
        self.assertEqual(r.run("echo $$"), r.run("echo $$"))     # one shell session
        self.assertEqual(r.run("exit 3; echo no"), "")           # a command cannot end it
        self.assertEqual(r.run("echo still"), "still")
        self.assertEqual(r.run("printf 'a\\nb\\n'"), "a\nb")
        r.close()

    def test_backend_uses_ssh_for_shell_and_logs_then_falls_back(self):
        d = tempfile.mkdtemp()
        api = core.MockAPI(os.path.join(d, "s.json"))
        r = self.runner()
        b = core.Backend(api, "mock", ssh=r)
        self.assertEqual(b.shell("echo via-ssh"), "via-ssh")
        self.assertEqual(b.post("diagnostics/command_prompt", {"command": "echo hi"}),
                         {"output": "hi"})
        r.argv = ["sh", "-c", "exit 1"]     # the SSH session dies...
        r.close()
        out = b.post("diagnostics/command_prompt", {"command": "ntpq -pn"})
        self.assertIn("192.0.2.123", out["output"])     # ...and the REST API takes over
        self.assertTrue(b.ssh_failed)


class EnvFileTests(unittest.TestCase):
    def args(self, *argv):
        import argparse
        p = argparse.ArgumentParser()
        core.add_common_args(p)
        return p.parse_args(list(argv))

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.env = os.path.join(self.dir, ".env")
        with open(self.env, "w", encoding="utf-8") as f:
            f.write("# settings\n"
                    "PFSENSE_HOST=192.0.2.1\n"
                    "export PFSENSE_API_KEY='abc 123'\n"
                    "PFSENSE_INSECURE=yes   # self-signed\n"
                    "PFSENSE_SSH=yes\n"
                    "PFSENSE_SSH_OPTIONS=A=1; B=2\n"
                    "PFSENSE_EDGE_HOST=198.51.100.1\n"
                    "PFSENSE_EDGE_SSH=ops@198.51.100.1\n")
        self.saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("PFSENSE_")}

    def tearDown(self):
        os.environ.update(self.saved)
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_reads_file(self):
        a = self.args("--env-file", self.env)
        core.apply_env(a)
        self.assertEqual((a.host, a.api_key, a.insecure, a.ssh, a.ssh_option),
                         ("192.0.2.1", "abc 123", True, "", ["A=1", "B=2"]))

    def test_command_line_and_environment_win(self):
        os.environ["PFSENSE_HOST"] = "192.0.2.9"
        a = self.args("--env-file", self.env)
        core.apply_env(a)
        self.assertEqual(a.host, "192.0.2.9")
        a = self.args("--env-file", self.env, "--host", "192.0.2.7")
        core.apply_env(a)
        self.assertEqual(a.host, "192.0.2.7")

    def test_profile(self):
        a = self.args("--env-file", self.env, "--profile", "edge")
        core.apply_env(a)
        self.assertEqual((a.host, a.ssh, a.api_key), ("198.51.100.1", "ops@198.51.100.1", "abc 123"))
        with self.assertRaises(SystemExit):
            core.apply_env(self.args("--env-file", self.env, "--profile", "nope"))

    def test_missing_named_file(self):
        with self.assertRaises(SystemExit):
            core.apply_env(self.args("--env-file", os.path.join(self.dir, "none.env")))


class TimerTest(unittest.TestCase):
    def test_unconfirmed_commit_rolls_back_by_itself(self):
        d = tempfile.mkdtemp()
        core.STATE_DIR = os.path.join(d, "state")
        api = core.MockAPI()
        backend = core.Backend(api, "timer-test")
        msgs = []
        c = core.Committer(backend, "test", out=msgs.append)
        act = {"op": "patch_interface", "id": "lan", "fields": {"enable": False}}
        self.assertTrue(c.commit([act], ["shutdown"], confirm_minutes=0.01))
        self.assertFalse([i for i in api.db["interfaces"] if i["id"] == "lan"][0]["enable"])
        time.sleep(1.5)
        self.assertTrue([i for i in api.db["interfaces"] if i["id"] == "lan"][0]["enable"])
        self.assertTrue(any("Rolled back" in m for m in msgs))


if __name__ == "__main__":
    unittest.main()
