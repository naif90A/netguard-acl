"""Unit tests for NetGuard-ACL.  Run:  python3 -m unittest discover -s tests -v"""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import netguard_acl as ng  # noqa: E402

SAMPLE_ACL = os.path.join(ROOT, "samples", "firewall.rules")
SAMPLE_LOG = os.path.join(ROOT, "samples", "network_events.log")


def write_tmp(text, suffix):
    fd, path = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    return path


def categories(findings, category):
    return [f for f in findings if f.category == category]


class TestParsing(unittest.TestCase):
    def test_cisco_wildcard_and_host(self):
        rules, warnings, _ = ng.parse_acl_file(SAMPLE_ACL)
        self.assertEqual(warnings, [])
        self.assertEqual(len(rules), 16)
        r70 = next(r for r in rules if r.seq == 70)
        self.assertEqual(str(r70.src), "198.51.100.0/24")
        self.assertEqual(str(r70.dst), "10.10.20.16/32")
        self.assertEqual(r70.dport, (3306, 3306))

    def test_iptables_syntax(self):
        path = write_tmp(
            "*filter\n"
            ":INPUT DROP [0:0]\n"
            "-A INPUT -p tcp -s 0.0.0.0/0 --dport 22 -j ACCEPT\n"
            "-A INPUT -p tcp -s 10.0.0.0/8 -d 10.0.0.5 --dport 8000:8100 -j ACCEPT\n"
            "-A INPUT -j DROP\n"
            "COMMIT\n", ".rules")
        try:
            rules, warnings, policy = ng.parse_acl_file(path)
        finally:
            os.remove(path)
        self.assertEqual(warnings, [])
        self.assertEqual(policy, "drop")
        self.assertEqual(len(rules), 3)
        self.assertEqual(rules[0].action, "permit")
        self.assertEqual(rules[0].src, ng.ANY_NET)
        self.assertEqual(rules[1].dport, (8000, 8100))
        self.assertEqual(rules[2].action, "deny")
        # chain policy DROP counts as default deny
        titles = [f.title for f in ng.audit_acl(rules, policy)]
        self.assertNotIn("No explicit default-deny at the end of the ACL", titles)


class TestAclAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules, _, cls.policy = ng.parse_acl_file(SAMPLE_ACL)
        cls.findings = ng.audit_acl(cls.rules, cls.policy)

    def test_any_any_permit_is_critical(self):
        hits = categories(self.findings, "permissive-rule")
        self.assertTrue(any(f.rule.seq == 90 and f.severity == "CRITICAL" for f in hits))

    def test_exposed_sensitive_ports(self):
        exposed = {f.rule.seq: f for f in categories(self.findings, "exposed-service")}
        for seq in (30, 40, 50, 60, 70):
            self.assertIn(seq, exposed)
        self.assertEqual(exposed[50].severity, "CRITICAL")   # Telnet, cleartext
        self.assertEqual(exposed[30].severity, "HIGH")       # SSH
        self.assertEqual(exposed[70].severity, "HIGH")       # MySQL from public /24
        # internal DB source must not be flagged
        self.assertNotIn(80, exposed)

    def test_internal_management_access_not_flagged(self):
        path = write_tmp(
            "10 permit tcp 10.20.0.0 0.0.0.255 host 10.10.5.10 eq 22\n"
            "20 permit tcp 192.168.50.0/24 host 10.10.20.15 eq 5432\n"
            "30 deny ip any any\n", ".rules")
        try:
            rules, _, policy = ng.parse_acl_file(path)
        finally:
            os.remove(path)
        self.assertEqual(ng.audit_acl(rules, policy), [])

    def test_missing_default_deny(self):
        self.assertTrue(categories(self.findings, "default-deny"))
        path = write_tmp("10 permit tcp any host 10.0.0.1 eq 443\n20 deny ip any any log\n", ".rules")
        try:
            rules, _, policy = ng.parse_acl_file(path)
        finally:
            os.remove(path)
        self.assertFalse(categories(ng.audit_acl(rules, policy), "default-deny"))


class TestShadowedRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rules, _, policy = ng.parse_acl_file(SAMPLE_ACL)
        cls.shadow = categories(ng.audit_acl(rules, policy), "shadowed-rule")

    def _find(self, seq):
        for f in self.shadow:
            if f.rule.seq == seq or seq in f.evidence.get("rules", []):
                return f
        return None

    def test_deny_after_broad_permit_is_shadowed(self):
        f = self._find(100)
        self.assertIsNotNone(f)
        self.assertEqual(f.evidence["shadowed_by"], 30)
        self.assertEqual(f.severity, "MEDIUM")
        f = self._find(140)
        self.assertIsNotNone(f)
        self.assertEqual(f.evidence["shadowed_by"], 90)

    def test_redundant_permit(self):
        f = self._find(80)
        self.assertIsNotNone(f)
        self.assertEqual(f.evidence["shadowed_by"], 60)
        self.assertEqual(f.severity, "LOW")

    def test_narrow_earlier_rule_does_not_shadow(self):
        # earlier rule only covers part of the later rule -> not shadowed
        path = write_tmp(
            "10 permit tcp 10.0.0.0 0.0.0.255 host 10.1.1.1 eq 443\n"
            "20 permit tcp any host 10.1.1.1 eq 443\n"
            "30 deny ip any any\n", ".rules")
        try:
            rules, _, policy = ng.parse_acl_file(path)
        finally:
            os.remove(path)
        self.assertEqual(categories(ng.audit_acl(rules, policy), "shadowed-rule"), [])

    def test_port_range_containment(self):
        path = write_tmp(
            "10 deny tcp any host 10.1.1.1 range 8000 8100\n"
            "20 permit tcp any host 10.1.1.1 eq 8080\n"
            "30 permit tcp any host 10.1.1.1 eq 9000\n"
            "40 deny ip any any\n", ".rules")
        try:
            rules, _, policy = ng.parse_acl_file(path)
        finally:
            os.remove(path)
        shadowed = categories(ng.audit_acl(rules, policy), "shadowed-rule")
        self.assertEqual([f.rule.seq for f in shadowed], [20])


def make_events(lines):
    path = write_tmp("\n".join(lines) + "\n", ".log")
    try:
        events, _ = ng.parse_log_file(path, year=2026)
    finally:
        os.remove(path)
    return events


def ssh_fail(ts, ip, user="root"):
    return f"{ts:%b %d %H:%M:%S} bastion sshd[123]: Failed password for {user} from {ip} port 50122 ssh2"


def fw_block(ts, src, dst, dport, inbound=True):
    io_part = "IN=eth0 OUT=eth1" if inbound else "IN=eth1 OUT=eth0"
    return (f"{ts:%b %d %H:%M:%S} fw kernel: [FW-BLOCK] {io_part} SRC={src} DST={dst} "
            f"PROTO=TCP SPT=44444 DPT={dport}")


class TestBruteForce(unittest.TestCase):
    def test_burst_detected(self):
        t0 = datetime(2026, 12, 22, 1, 0, 0)
        lines = [ssh_fail(t0 + timedelta(seconds=3 * i), "203.0.113.77") for i in range(12)]
        hits = ng.detect_bruteforce(make_events(lines), threshold=8, window=60)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].evidence["src_ip"], "203.0.113.77")
        self.assertEqual(hits[0].evidence["max_failures_in_window"], 12)

    def test_slow_attempts_not_flagged(self):
        # 12 failures, but one every 30 s -> never 8 inside 60 s
        t0 = datetime(2026, 12, 22, 1, 0, 0)
        lines = [ssh_fail(t0 + timedelta(seconds=30 * i), "198.51.100.9") for i in range(12)]
        self.assertEqual(ng.detect_bruteforce(make_events(lines), threshold=8, window=60), [])

    def test_sample_log(self):
        events, skipped = ng.parse_log_file(SAMPLE_LOG, year=2026)
        self.assertEqual(skipped, 0)
        hits = ng.detect_bruteforce(events)
        self.assertEqual([h.evidence["src_ip"] for h in hits], ["203.0.113.77"])


class TestPortScan(unittest.TestCase):
    def test_vertical_scan_detected(self):
        t0 = datetime(2026, 12, 22, 2, 0, 0)
        ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 8080]
        lines = [fw_block(t0 + timedelta(seconds=2 * i), "198.51.100.23", "10.10.5.10", p)
                 for i, p in enumerate(ports)]
        hits = ng.detect_portscan(make_events(lines), distinct_ports=15, window=120)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].evidence["scan_type"], "vertical")
        self.assertEqual(hits[0].evidence["distinct_ports"], 17)

    def test_horizontal_scan_detected(self):
        t0 = datetime(2026, 12, 22, 2, 0, 0)
        lines = []
        for i in range(20):
            host = f"10.10.5.{10 + (i % 5)}"
            lines.append(fw_block(t0 + timedelta(seconds=i), "192.0.2.99", host, 1000 + i))
        hits = ng.detect_portscan(make_events(lines), distinct_ports=15, window=120)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].evidence["scan_type"], "horizontal")

    def test_repeated_same_port_not_scan(self):
        t0 = datetime(2026, 12, 22, 2, 0, 0)
        lines = [fw_block(t0 + timedelta(seconds=i), "192.0.2.50", "10.10.5.10", 445) for i in range(40)]
        self.assertEqual(ng.detect_portscan(make_events(lines)), [])

    def test_sample_log(self):
        events, _ = ng.parse_log_file(SAMPLE_LOG, year=2026)
        hits = ng.detect_portscan(events)
        self.assertEqual([h.evidence["src_ip"] for h in hits], ["198.51.100.23"])


class TestBlockedEgress(unittest.TestCase):
    def test_periodic_beacon_is_high(self):
        events, _ = ng.parse_log_file(SAMPLE_LOG, year=2026)
        hits = ng.detect_blocked_egress(events)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].evidence["src_ip"], "10.30.12.41")
        self.assertTrue(hits[0].evidence["periodic"])
        self.assertEqual(hits[0].severity, "HIGH")


class TestScoringAndJson(unittest.TestCase):
    def test_score_bounds(self):
        self.assertEqual(ng.risk_score([]), 0)
        many = [ng.Finding("CRITICAL", "x", "t", "d")] * 10
        self.assertEqual(ng.risk_score(many), 100)

    def test_json_export(self):
        out = write_tmp("", ".json")
        buf = io.StringIO()
        try:
            with redirect_stdout(buf):
                code = ng.main(["--acl", SAMPLE_ACL, "--log", SAMPLE_LOG, "--json-out", out, "--no-color"])
            with open(out) as fh:
                data = json.load(fh)
        finally:
            os.remove(out)
        self.assertEqual(code, 2)
        self.assertEqual(data["tool"], "NetGuard-ACL")
        self.assertEqual(data["acl_rules_parsed"], 16)
        self.assertGreater(data["risk_score"], 0)
        self.assertLessEqual(data["risk_score"], 100)
        cats = {f["category"] for f in data["acl_findings"] + data["log_findings"]}
        for expected in ("permissive-rule", "exposed-service", "shadowed-rule",
                         "default-deny", "brute-force", "port-scan", "blocked-egress"):
            self.assertIn(expected, cats)
        self.assertIn("Risk Score", buf.getvalue())
        self.assertNotIn("\x1b[", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
