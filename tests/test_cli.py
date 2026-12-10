"""End-to-end tests against the built-in mock firewall.

    python -m unittest discover -s tests
"""
import json
import os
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


class IosTests(unittest.TestCase):
    def test_system_settings_diagnostics_and_line(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "terminal length 0", "ping 192.168.10.50 repeat 3", "ping 192.0.2.1 repeat 2",
            "traceroute 8.8.8.8", "en", "show arp", "show ntp status", "show logging",
            "conf t", "hostname edge-fw", "ip domain-name example.net", "ip name-server 8.8.8.8",
            "ntp server 192.0.2.10 prefer", "logging host 192.168.10.60",
            "clock timezone MST -7", "banner motd hello", "line vty 0 4", "exec-timeout 15 0",
            "exit", "alias exec sib show ip interface brief", "end", "write memory", "",
            "show running-config", "sib", "dir", "exit"])
        self.assertIn("!!!", out)
        self.assertIn("Success rate is 0 percent (0/2)", out)
        self.assertIn("  2 8.8.8.8", out)
        self.assertIn("0200.0000.1050", out)
        self.assertIn("Clock is synchronized, stratum 2", out)
        self.assertIn("Accepted publickey", out)
        self.assertIn("Not available on pfSense", out)
        self.assertIn("edge-fw#", out)
        for line in ("hostname edge-fw", "clock timezone Etc/GMT+7", "ip domain name example.net",
                     "ip name-server 8.8.8.8", "logging host 192.168.10.60",
                     "ntp server 192.0.2.10 prefer", " exec-timeout 15 0",
                     "alias exec sib show ip interface brief"):
            self.assertIn(line, out)
        self.assertIn("WAN2                   unassigned", out)
        with open(s.state, encoding="utf-8") as f:
            db = json.load(f)
        self.assertEqual(db["hostname"]["hostname"], "edge-fw")
        self.assertEqual(db["timezone"]["timezone"], "Etc/GMT+7")
        self.assertTrue(db["logsettings"]["enableremotelogging"])
        out = s.run("ios_pfsense.py", ["en", "rollback", "", "show run | include hostname",
                                       "exit"])
        self.assertIn("hostname lab-fw", out)
        with open(s.state, encoding="utf-8") as f:
            db = json.load(f)
        self.assertEqual(db["dns"]["dnsserver"], ["1.1.1.1", "9.9.9.9"])
        self.assertFalse(db["logsettings"]["enableremotelogging"])
        self.assertEqual([t["timeserver"] for t in db["ntp"]], ["0.pool.ntp.org"])

    def test_acl_commit_confirm_and_rollback(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "conf t",
            "ip access-list extended WEB",
            "permit tcp any host 192.168.20.40 eq 443",
            "deny ip any any log",
            "exit", "int SERVERS", "ip access-group WEB in", "end",
            "commit",
            "commit confirmed 5", "",
            "configure confirm",
            "sh access-lists WEB", "exit"])
        self.assertIn("commit confirmed <minutes>", out)
        self.assertIn("[OK]", out)
        self.assertIn("Commit confirmed.", out)
        self.assertIn("10 permit tcp any host 192.168.20.40 eq 443", out)
        self.assertEqual(s.rules("opt1")[:3], [
            "[ext-acl WEB 10]", "[ext-acl WEB 20]", "[ext-acl WEB deny-all] implicit deny"])

        out = s.run("ios_pfsense.py", ["en", "rollback", "", "exit"])
        self.assertIn("Rolled back", out)
        self.assertEqual(s.rules("opt1"), ["Allow SERVERS to any"])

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

    def test_routes_commit_without_confirm(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "conf t", "ip route 10.50.0.0 255.255.0.0 192.168.20.5", "end",
            "write memory", "", "sh ip route static", "exit"])
        self.assertIn("[OK]", out)
        self.assertIn("S    10.50.0.0/16 [1/0] via 192.168.20.5, SERVERS", out)
        out = s.run("ios_pfsense.py", [
            "en", "conf t", "no ip route 10.50.0.0 255.255.0.0", "end", "write memory", "",
            "exit"])
        self.assertIn("remove gateway GW_192_168_20_5", out)
        with open(s.state, encoding="utf-8") as f:
            names = [g["name"] for g in json.load(f)["gateways"]]
        self.assertNotIn("GW_192_168_20_5", names)

    def test_placement_not_supported_rolls_back(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "conf t", "access-list 101 permit tcp any any eq 443", "int LAN",
            "ip access-group 101 in", "end", "commit confirmed 2", "", "exit"],
            "--mock-no-placement")
        self.assertIn("did not keep the managed rules in order", out)
        self.assertEqual(s.rules("lan"), ["Default allow LAN to any rule"])

    def test_exit_with_unconfirmed_commit_rolls_back(self):
        s = Session()
        out = s.run("ios_pfsense.py", [
            "en", "conf t", "int LAN", "shutdown", "end", "commit confirmed 1", "",
            "exit", "n"])
        self.assertIn("Rolled back", out)
        with open(s.state, encoding="utf-8") as f:
            lan = [i for i in json.load(f)["interfaces"] if i["id"] == "lan"][0]
        self.assertTrue(lan["enable"])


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
            "commit confirmed 5", "y",
            "run request commit confirm",
            "exit", "show running security-policy", "exit"])
        self.assertIn("App-ID is not available", out)
        self.assertIn("Configuration committed successfully", out)
        self.assertIn('"ALLOW-SSH; index: 1"', out)
        self.assertEqual(s.rules("lan")[:3], [
            "[pan ALLOW-SSH 1] to:SERVERS", "[pan ALLOW-WEB 1] to:SERVERS",
            "[pan-default interzone] interzone-default deny"])

    def test_validation_and_edit(self):
        s = Session()
        out = s.run("panos_pfsense.py", [
            "configure", "edit rulebase security rules R1", "set action deny",
            "show", "top", "commit confirmed 2", "revert config", "exit"])
        self.assertIn("[edit rulebase security rules R1]", out)
        self.assertIn("action deny;", out)
        self.assertIn("'from' is not set", out)
        self.assertIn("Discarded 1", out)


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
