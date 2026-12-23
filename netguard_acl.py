#!/usr/bin/env python3
"""
NetGuard-ACL - Firewall ACL auditor and security log threat analyzer.

Usage:
    python3 netguard_acl.py --acl samples/firewall.rules --log samples/network_events.log
    python3 netguard_acl.py --acl samples/firewall.rules --json-out report.json

Author: Naif Aldossari
"""

import argparse
import ipaddress
import json
import os
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime

VERSION = "1.0.0"

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_WEIGHT = {"CRITICAL": 20, "HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}

# Ports that should never be reachable from untrusted networks.
SENSITIVE_PORTS = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
    5432: "PostgreSQL",
    3306: "MySQL",
}
CLEARTEXT_PORTS = {23}

# Networks considered internal / trusted for exposure checks.
TRUSTED_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]

ANY_NET = ipaddress.ip_network("0.0.0.0/0")
ALL_PORTS = (0, 65535)

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def parse_network(token, wildcard=None):
    """Return an IPv4Network from 'any', 'X', 'X/prefix' or 'X <wildcard>'."""
    token = token.lower()
    if token in ("any", "any4", "0.0.0.0/0"):
        return ANY_NET
    if wildcard is not None:
        wc = ipaddress.IPv4Address(wildcard)
        mask = ipaddress.IPv4Address(int(wc) ^ 0xFFFFFFFF)
        return ipaddress.ip_network(f"{token}/{mask}", strict=False)
    if "/" in token:
        return ipaddress.ip_network(token, strict=False)
    return ipaddress.ip_network(f"{token}/32", strict=False)


def is_trusted(net):
    """A source is trusted only if it is fully contained in RFC1918 space."""
    return any(net.subnet_of(t) for t in TRUSTED_NETS)


def port_in_range(port, rng):
    return rng[0] <= port <= rng[1]


def range_contains(outer, inner):
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def fmt_ports(rng):
    if rng == ALL_PORTS:
        return "any"
    if rng[0] == rng[1]:
        return str(rng[0])
    return f"{rng[0]}-{rng[1]}"


def fmt_net(net):
    if net == ANY_NET:
        return "any"
    if net.prefixlen == 32:
        return str(net.network_address)
    return str(net)


# --------------------------------------------------------------------------- #
# ACL parsing
# --------------------------------------------------------------------------- #

class Rule:
    def __init__(self, line_no, seq, action, proto, src, dst, dport, raw):
        self.line_no = line_no
        self.seq = seq
        self.action = action        # "permit" or "deny"
        self.proto = proto          # ip, tcp, udp, icmp
        self.src = src
        self.dst = dst
        self.dport = dport          # (lo, hi)
        self.raw = raw.strip()

    def covers(self, other):
        """True if every packet matching other also matches this rule."""
        if self.proto != "ip" and self.proto != other.proto:
            return False
        if not other.src.subnet_of(self.src):
            return False
        if not other.dst.subnet_of(self.dst):
            return False
        return range_contains(self.dport, other.dport)

    def same_match(self, other):
        return (self.proto, self.src, self.dst, self.dport) == \
               (other.proto, other.src, other.dst, other.dport)

    def to_dict(self):
        return {
            "rule": self.seq,
            "line": self.line_no,
            "action": self.action,
            "protocol": self.proto,
            "source": fmt_net(self.src),
            "destination": fmt_net(self.dst),
            "dst_port": fmt_ports(self.dport),
            "raw": self.raw,
        }


PROTOCOLS = {"ip", "tcp", "udp", "icmp"}
_PORT_OPS = {"eq", "range", "gt", "lt", "neq"}


def _read_addr(tokens, i):
    """Read a Cisco-style address starting at tokens[i]; return (network, next_index)."""
    tok = tokens[i].lower()
    if tok == "any":
        return ANY_NET, i + 1
    if tok == "host":
        return parse_network(tokens[i + 1]), i + 2
    if i + 1 < len(tokens) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tokens[i + 1]) \
            and tokens[i + 1].split(".")[0] in ("0", "255"):
        # wildcard mask follows, e.g. "10.0.0.0 0.0.0.255"
        try:
            return parse_network(tok, tokens[i + 1]), i + 2
        except ValueError:
            pass
    return parse_network(tok), i + 1


def _read_port(tokens, i):
    """Read an optional Cisco port operator; return (range, next_index)."""
    if i >= len(tokens) or tokens[i].lower() not in _PORT_OPS:
        return ALL_PORTS, i
    op = tokens[i].lower()
    if op == "eq":
        p = int(tokens[i + 1])
        return (p, p), i + 2
    if op == "range":
        return (int(tokens[i + 1]), int(tokens[i + 2])), i + 3
    if op == "gt":
        return (int(tokens[i + 1]) + 1, 65535), i + 2
    if op == "lt":
        return (0, int(tokens[i + 1]) - 1), i + 2
    # neq is not one contiguous range; treat conservatively as any port
    return ALL_PORTS, i + 2


def parse_cisco(line, line_no, position):
    tokens = line.split()
    i = 0
    seq = None
    if tokens[0].lower() == "access-list":
        i = 2  # skip "access-list <name>"
    if tokens[i].isdigit():
        seq = int(tokens[i])
        i += 1
    action = tokens[i].lower()
    if action not in ("permit", "deny"):
        raise ValueError("expected permit/deny")
    i += 1
    proto = tokens[i].lower()
    if proto not in PROTOCOLS:
        raise ValueError(f"unsupported protocol '{proto}'")
    i += 1
    src, i = _read_addr(tokens, i)
    dst, i = _read_addr(tokens, i)
    dport, _ = _read_port(tokens, i)
    return Rule(line_no, seq if seq is not None else position, action, proto,
                src, dst, dport, line)


def _ipt_value(tokens, flag):
    for idx, t in enumerate(tokens):
        if t == flag and idx + 1 < len(tokens):
            return tokens[idx + 1]
    return None


def parse_iptables(line, line_no, position):
    tokens = line.split()
    target = (_ipt_value(tokens, "-j") or "").upper()
    if target == "ACCEPT":
        action = "permit"
    elif target in ("DROP", "REJECT"):
        action = "deny"
    else:
        raise ValueError(f"unsupported iptables target '{target}'")
    proto = (_ipt_value(tokens, "-p") or "ip").lower()
    if proto == "all":
        proto = "ip"
    src_tok = _ipt_value(tokens, "-s") or "any"
    dst_tok = _ipt_value(tokens, "-d") or "any"
    src = parse_network(src_tok)
    dst = parse_network(dst_tok)
    dport_tok = _ipt_value(tokens, "--dport")
    if dport_tok:
        if ":" in dport_tok:
            lo, hi = dport_tok.split(":")
            dport = (int(lo or 0), int(hi or 65535))
        else:
            dport = (int(dport_tok), int(dport_tok))
    else:
        dport = ALL_PORTS
    return Rule(line_no, position, action, proto, src, dst, dport, line)


def parse_acl_file(path):
    """Parse a rules file. Returns (rules, warnings, default_policy)."""
    rules, warnings = [], []
    default_policy = None
    position = 0
    with open(path, encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            line = raw.strip()
            if not line or line[0] in "#!":
                continue
            low = line.lower()
            if "remark" in low.split()[:4]:
                continue
            m = re.match(r"default[- ]policy\s*[:=]?\s*(\w+)", low)
            if m:
                default_policy = m.group(1)
                continue
            if low.startswith(":") or low.startswith("*") or low == "commit":
                # iptables-save chain policy, e.g. ":INPUT DROP [0:0]"
                m = re.match(r":\S+\s+(accept|drop)", low)
                if m:
                    default_policy = m.group(1)
                continue
            position += 1
            try:
                if line.startswith("-A") or line.startswith("-I"):
                    rules.append(parse_iptables(line, line_no, position))
                else:
                    rules.append(parse_cisco(line, line_no, position))
            except (ValueError, IndexError) as exc:
                warnings.append(f"line {line_no}: could not parse ({exc}): {line}")
                position -= 1
    return rules, warnings, default_policy


# --------------------------------------------------------------------------- #
# ACL auditing
# --------------------------------------------------------------------------- #

class Finding:
    def __init__(self, severity, category, title, detail, rule=None, source="acl", evidence=None):
        self.severity = severity
        self.category = category
        self.title = title
        self.detail = detail
        self.rule = rule
        self.source = source
        self.evidence = evidence or {}

    def to_dict(self):
        d = {
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "source": self.source,
        }
        if self.rule is not None:
            d["rule"] = self.rule.seq
            d["line"] = self.rule.line_no
        d.update(self.evidence)
        return d


def audit_acl(rules, default_policy=None):
    findings = []

    for rule in rules:
        if rule.action != "permit":
            continue

        sensitive_hit = [p for p in SENSITIVE_PORTS
                         if rule.proto in ("tcp", "ip") and port_in_range(p, rule.dport)]
        catch_all = rule.src == ANY_NET and rule.dst == ANY_NET and rule.dport == ALL_PORTS

        # 1) Overly permissive ANY -> ANY allow
        if rule.src == ANY_NET and rule.dst == ANY_NET and rule.dport == ALL_PORTS:
            findings.append(Finding(
                "CRITICAL", "permissive-rule",
                f"Rule {rule.seq}: permit ANY -> ANY ({rule.proto}) allows all traffic",
                "Source, destination and ports are unrestricted; this bypasses the policy.",
                rule))
        elif rule.src == ANY_NET and rule.dst == ANY_NET and not sensitive_hit:
            findings.append(Finding(
                "MEDIUM", "permissive-rule",
                f"Rule {rule.seq}: any source to any destination on port {fmt_ports(rule.dport)}",
                "Broad allow; restrict the destination to the hosts that actually serve this port.",
                rule))

        # 2) Sensitive management / DB ports reachable from untrusted sources
        if sensitive_hit and not catch_all and not is_trusted(rule.src):
            names = ", ".join(f"{p}/{SENSITIVE_PORTS[p]}" for p in sensitive_hit)
            cleartext = any(p in CLEARTEXT_PORTS for p in sensitive_hit)
            sev = "CRITICAL" if cleartext else "HIGH"
            scope = "the Internet (any)" if rule.src == ANY_NET else f"untrusted {fmt_net(rule.src)}"
            note = " Telnet is cleartext." if cleartext else ""
            findings.append(Finding(
                sev, "exposed-service",
                f"Rule {rule.seq}: {names} permitted from {scope}",
                f"Destination {fmt_net(rule.dst)}; restrict management/database access to VPN or jump hosts." + note,
                rule, evidence={"ports": sensitive_hit}))

    # 3) Shadowed / redundant rules
    for idx, later in enumerate(rules):
        for earlier in rules[:idx]:
            if not earlier.covers(later):
                continue
            if earlier.action == later.action:
                kind = "redundant" if earlier.same_match(later) else "redundant (covered)"
                sev = "LOW"
                detail = (f"Rule {earlier.seq} already permits everything rule {later.seq} matches; "
                          "the later rule has no effect.") \
                    if earlier.action == "permit" else \
                    (f"Rule {earlier.seq} already denies everything rule {later.seq} matches; "
                     "the later rule has no effect.")
            else:
                kind = "shadowed"
                sev = "MEDIUM"
                detail = (f"Earlier rule {earlier.seq} ({earlier.action}) already matches all traffic for "
                          f"rule {later.seq} ({later.action}), so it is never evaluated.")
            findings.append(Finding(
                sev, "shadowed-rule",
                f"Rule {later.seq} is {kind} by rule {earlier.seq}",
                detail, later, evidence={"shadowed_by": earlier.seq}))
            break  # report only the first rule that shadows it

    findings = _group_shadowed(findings)

    # 4) Default deny
    if rules:
        last = rules[-1]
        explicit = (last.action == "deny" and last.src == ANY_NET and last.dst == ANY_NET
                    and last.dport == ALL_PORTS and last.proto == "ip")
        implicit = (default_policy or "").lower() in ("drop", "deny", "reject")
        if not explicit and not implicit:
            findings.append(Finding(
                "MEDIUM", "default-deny",
                "No explicit default-deny at the end of the ACL",
                "Add 'deny ip any any log' as the last rule to make denied traffic visible.",
                evidence={"last_rule": last.seq}))

    return findings



def _group_shadowed(findings):
    """Merge shadowed/redundant findings that share the same earlier rule and kind."""
    out, groups = [], {}
    for f in findings:
        if f.category != "shadowed-rule":
            out.append(f)
            continue
        kind = "shadowed" if " is shadowed " in f.title else "redundant"
        key = (f.evidence["shadowed_by"], kind)
        if key not in groups:
            groups[key] = [f]
            out.append(f)
        else:
            groups[key].append(f)
    for (by, kind), members in groups.items():
        if len(members) < 2:
            continue
        head = members[0]
        seqs = [str(m.rule.seq) for m in members]
        listed = ", ".join(seqs[:-1]) + " and " + seqs[-1]
        head.title = f"Rules {listed} are {kind} by rule {by}"
        if kind == "shadowed":
            head.detail = (f"Rule {by} matches everything these rules match, "
                           "so they are never evaluated.")
        else:
            head.detail = (f"Rule {by} already covers everything these rules match; "
                           "they have no effect.")
        head.evidence["rules"] = [m.rule.seq for m in members]
    return out

# --------------------------------------------------------------------------- #
# Log parsing
# --------------------------------------------------------------------------- #

class Event:
    __slots__ = ("ts", "src", "dst", "dport", "proto", "action", "service", "auth_failed", "raw")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))


SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})")
ISO_TS = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})")
KV = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT|IN|OUT)=(\S*)")
SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
SSH_INVALID = re.compile(r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+)")
RDP_FAIL = re.compile(r"RDP.*(?:fail|denied).*?(?:from|SRC=)\s*(\d+\.\d+\.\d+\.\d+)", re.I)


def parse_timestamp(line, year):
    m = ISO_TS.match(line)
    if m:
        return datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
    m = SYSLOG_TS.match(line)
    if m and m.group(1) in MONTHS:
        return datetime(year, MONTHS[m.group(1)], int(m.group(2)),
                        int(m.group(3)), int(m.group(4)), int(m.group(5)))
    return None


def _classify_direction(kv, src, dst):
    if kv.get("OUT") and not kv.get("IN"):
        return "egress"
    try:
        if src and dst and is_trusted(parse_network(src)) and not is_trusted(parse_network(dst)):
            return "egress"
    except ValueError:
        pass
    return "ingress"


def parse_log_file(path, year=None):
    year = year or datetime.now().year
    events, skipped = [], 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            ts = parse_timestamp(line, year)
            if ts is None:
                skipped += 1
                continue
            ev = Event(ts=ts, raw=line, auth_failed=False, action=None, proto=None,
                       src=None, dst=None, dport=None, service=None)

            kv = dict(KV.findall(line))
            if kv:
                ev.src = kv.get("SRC") or None
                ev.dst = kv.get("DST") or None
                ev.proto = kv.get("PROTO")
                ev.dport = int(kv["DPT"]) if kv.get("DPT", "").isdigit() else None
                upper = line.upper()
                if any(w in upper for w in ("BLOCK", "DROP", "DENY", "REJECT")):
                    ev.action = "deny"
                elif any(w in upper for w in ("ALLOW", "ACCEPT", "PERMIT")):
                    ev.action = "permit"
                ev.service = _classify_direction(kv, ev.src, ev.dst)

            m = SSH_FAIL.search(line) or SSH_INVALID.search(line)
            if m:
                ev.src = m.group(2)
                ev.service = "ssh"
                ev.dport = 22
                ev.auth_failed = "Failed" in line
                ev.action = "deny" if ev.auth_failed else ev.action
            elif "sshd" in line and "Accepted" in line:
                m2 = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
                if m2:
                    ev.src = m2.group(1)
                ev.service = "ssh"
                ev.dport = 22
                ev.action = "permit"
            else:
                m = RDP_FAIL.search(line)
                if m:
                    ev.src = m.group(1)
                    ev.service = "rdp"
                    ev.dport = 3389
                    ev.auth_failed = True

            if ev.src:
                events.append(ev)
            else:
                skipped += 1
    events.sort(key=lambda e: e.ts)
    return events, skipped


# --------------------------------------------------------------------------- #
# Log threat detection
# --------------------------------------------------------------------------- #

def detect_bruteforce(events, threshold=8, window=60):
    """Sliding window per source IP over failed SSH/RDP authentications."""
    per_src = defaultdict(list)
    for ev in events:
        if ev.auth_failed and ev.service in ("ssh", "rdp"):
            per_src[(ev.src, ev.service)].append(ev)

    findings = []
    for (src, service), fails in sorted(per_src.items()):
        win = deque()
        best, best_span = 0, None
        for ev in fails:
            win.append(ev)
            while (ev.ts - win[0].ts).total_seconds() > window:
                win.popleft()
            if len(win) > best:
                best = len(win)
                best_span = (win[0].ts, ev.ts)
        if best >= threshold:
            users = Counter()
            for ev in fails:
                m = re.search(r"for (?:invalid user )?(\S+) from", ev.raw)
                if m:
                    users[m.group(1)] += 1
            sev = "CRITICAL" if best >= threshold * 2 else "HIGH"
            span = int((best_span[1] - best_span[0]).total_seconds())
            targeted = ", ".join(u for u, _ in users.most_common(4))
            findings.append(Finding(
                sev, "brute-force",
                f"{service.upper()} brute-force from {src}: {best} failures in {span}s",
                f"{len(fails)} failed logins, {fails[0].ts:%H:%M:%S}-{fails[-1].ts:%H:%M:%S}"
                + (f"; targeted users: {targeted}" if targeted else ""),
                source="log",
                evidence={"src_ip": src, "service": service, "max_failures_in_window": best,
                          "total_failures": len(fails), "window_seconds": window}))
    return findings


def detect_portscan(events, distinct_ports=15, window=120):
    """Flag a source denied on many distinct destination ports inside a short window."""
    per_src = defaultdict(list)
    for ev in events:
        if ev.dport is not None and ev.action == "deny" and not ev.auth_failed \
                and ev.service != "egress":
            per_src[ev.src].append(ev)

    findings = []
    for src, probes in sorted(per_src.items()):
        win = deque()
        counts = Counter()
        best_ports, best_hosts, best_span = 0, 0, None
        for ev in probes:
            win.append(ev)
            counts[ev.dport] += 1
            while (ev.ts - win[0].ts).total_seconds() > window:
                old = win.popleft()
                counts[old.dport] -= 1
                if counts[old.dport] == 0:
                    del counts[old.dport]
            if len(counts) > best_ports:
                best_ports = len(counts)
                best_hosts = len({e.dst for e in win})
                best_span = (win[0].ts, ev.ts)
        if best_ports >= distinct_ports:
            scan_type = "horizontal" if best_hosts >= 3 else "vertical"
            span = int((best_span[1] - best_span[0]).total_seconds())
            findings.append(Finding(
                "HIGH", "port-scan",
                f"{scan_type.capitalize()} port scan from {src}: {best_ports} distinct ports in {span}s",
                f"{len(probes)} blocked probes total against {len({e.dst for e in probes})} host(s).",
                source="log",
                evidence={"src_ip": src, "scan_type": scan_type,
                          "distinct_ports": best_ports, "hosts": best_hosts,
                          "window_seconds": window}))
    return findings


def detect_blocked_egress(events, threshold=5):
    """Internal hosts repeatedly blocked while connecting out (possible C2 beaconing)."""
    groups = defaultdict(list)
    for ev in events:
        if ev.service == "egress" and ev.action == "deny" and ev.src and ev.dst:
            groups[(ev.src, ev.dst, ev.dport)].append(ev)

    findings = []
    for (src, dst, dport), evs in sorted(groups.items(), key=lambda kv: str(kv[0])):
        if len(evs) < threshold:
            continue
        gaps = [(b.ts - a.ts).total_seconds() for a, b in zip(evs, evs[1:])]
        periodic = False
        if len(gaps) >= 3:
            avg = sum(gaps) / len(gaps)
            periodic = avg > 0 and all(abs(g - avg) <= max(2.0, avg * 0.2) for g in gaps)
        sev = "HIGH" if periodic or len(evs) >= threshold * 3 else "MEDIUM"
        findings.append(Finding(
            sev, "blocked-egress",
            f"Repeated blocked egress: {src} -> {dst}:{dport} ({len(evs)} attempts)",
            "Connections repeat at a near-constant interval, consistent with C2 beaconing."
            if periodic else "Internal host keeps trying an outbound connection the firewall denies.",
            source="log",
            evidence={"src_ip": src, "dst_ip": dst, "dst_port": dport,
                      "attempts": len(evs), "periodic": periodic}))
    return findings


# --------------------------------------------------------------------------- #
# Scoring and reporting
# --------------------------------------------------------------------------- #

def risk_score(findings):
    return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in findings))


def risk_label(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 55:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


class Palette:
    CODES = {"CRITICAL": "\x1b[1;97;41m", "HIGH": "\x1b[1;31m", "MEDIUM": "\x1b[1;33m",
             "LOW": "\x1b[1;36m", "INFO": "\x1b[0;37m", "head": "\x1b[1;97m",
             "dim": "\x1b[2m", "accent": "\x1b[1;34m", "ok": "\x1b[1;32m", "reset": "\x1b[0m"}

    def __init__(self, enabled):
        self.enabled = enabled

    def __call__(self, key, text):
        if not self.enabled:
            return text
        return f"{self.CODES[key]}{text}{self.CODES['reset']}"


def sort_findings(findings):
    return sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity])


def render_report(acl_path, rules, acl_findings, log_path, events, log_findings, warnings, color=True, verbose=True):
    c = Palette(color)
    out = []
    width = 78
    bar = "=" * width
    out.append(c("accent", bar))
    out.append(c("head", f"  NetGuard-ACL v{VERSION}  |  Firewall ACL Auditor & Threat Log Analyzer"))
    out.append(c("accent", bar))

    def section(title, findings):
        out.append("")
        out.append(c("head", title))
        out.append(c("dim", "-" * width))
        if not findings:
            out.append("  " + c("ok", "No issues found."))
        for f in sort_findings(findings):
            tag = f"[{f.severity}]"
            out.append(f"  {c(f.severity, f'{tag:<10}')} {f.title}")
            if verbose:
                out.append(f"  {'':<10} {c('dim', f.detail)}")

    if acl_path:
        section(f"[1] ACL Rule Audit  -  {acl_path}  ({len(rules)} rules parsed)", acl_findings)
    if log_path:
        section(f"[2] Security Log Analysis  -  {log_path}  ({len(events)} events parsed)", log_findings)

    if warnings:
        out.append("")
        out.append(c("head", "[!] Parser warnings"))
        for w in warnings:
            out.append("  " + c("dim", w))

    everything = (acl_findings or []) + (log_findings or [])
    counts = Counter(f.severity for f in everything)
    score = risk_score(everything)
    label = risk_label(score)
    filled = round(score / 100 * 30)
    meter = "#" * filled + "." * (30 - filled)

    out.append("")
    out.append(c("accent", bar))
    summary = "   ".join(f"{c(s, s)}: {counts.get(s, 0)}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
    out.append(f"  Findings: {len(everything)}    {summary}")
    out.append(f"  Risk Score: {c(label, f'{score}/100')}  [{c(label, meter)}]  {c(label, label)}")
    out.append(c("accent", bar))
    return "\n".join(out)


def build_json(acl_path, rules, acl_findings, log_path, events, log_findings, warnings):
    everything = (acl_findings or []) + (log_findings or [])
    counts = Counter(f.severity for f in everything)
    score = risk_score(everything)
    return {
        "tool": "NetGuard-ACL",
        "version": VERSION,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "inputs": {"acl": acl_path, "log": log_path},
        "acl_rules_parsed": len(rules),
        "log_events_parsed": len(events),
        "risk_score": score,
        "risk_level": risk_label(score),
        "severity_counts": {s: counts.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW")},
        "acl_findings": [f.to_dict() for f in sort_findings(acl_findings or [])],
        "log_findings": [f.to_dict() for f in sort_findings(log_findings or [])],
        "parser_warnings": warnings,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="netguard_acl.py",
        description="Audit firewall ACL rules and analyze security logs for attack patterns.")
    ap.add_argument("--acl", help="firewall ACL file (Cisco or iptables syntax)")
    ap.add_argument("--log", help="syslog / firewall / auth log file")
    ap.add_argument("--json-out", help="write a structured JSON report to this file")
    ap.add_argument("--bf-threshold", type=int, default=8,
                    help="failed logins per source within the window to flag brute-force (default 8)")
    ap.add_argument("--bf-window", type=int, default=60,
                    help="brute-force sliding window in seconds (default 60)")
    ap.add_argument("--scan-ports", type=int, default=15,
                    help="distinct denied ports per source to flag a port scan (default 15)")
    ap.add_argument("--scan-window", type=int, default=120,
                    help="port-scan sliding window in seconds (default 120)")
    ap.add_argument("--egress-threshold", type=int, default=5,
                    help="blocked outbound attempts to flag repeated egress (default 5)")
    ap.add_argument("--year", type=int, default=None,
                    help="year for syslog timestamps without a year (default: current year)")
    ap.add_argument("--brief", action="store_true",
                    help="one line per finding (hide the explanation line)")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    ap.add_argument("--color", action="store_true", help="force ANSI colors even when piped")
    ap.add_argument("--version", action="version", version=f"NetGuard-ACL {VERSION}")
    args = ap.parse_args(argv)

    if not args.acl and not args.log:
        ap.error("provide --acl and/or --log")

    warnings = []
    rules, acl_findings = [], None
    events, log_findings = [], None

    if args.acl:
        if not os.path.isfile(args.acl):
            ap.error(f"ACL file not found: {args.acl}")
        rules, w, default_policy = parse_acl_file(args.acl)
        warnings += w
        acl_findings = audit_acl(rules, default_policy)

    if args.log:
        if not os.path.isfile(args.log):
            ap.error(f"log file not found: {args.log}")
        events, skipped = parse_log_file(args.log, args.year)
        if skipped:
            warnings.append(f"{skipped} log line(s) skipped (no timestamp or source address)")
        log_findings = (
            detect_bruteforce(events, args.bf_threshold, args.bf_window)
            + detect_portscan(events, args.scan_ports, args.scan_window)
            + detect_blocked_egress(events, args.egress_threshold)
        )

    color = args.color or (sys.stdout.isatty() and not args.no_color)
    if args.no_color:
        color = False
    print(render_report(args.acl, rules, acl_findings, args.log, events, log_findings, warnings, color, verbose=not args.brief))

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(build_json(args.acl, rules, acl_findings, args.log, events,
                                 log_findings, warnings), fh, indent=2)
        print(f"\nJSON report written to {args.json_out}")

    everything = (acl_findings or []) + (log_findings or [])
    return 2 if any(f.severity == "CRITICAL" for f in everything) else 0


if __name__ == "__main__":
    sys.exit(main())
