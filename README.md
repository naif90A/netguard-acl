# NetGuard-ACL

A small command-line tool that audits firewall ACL rules and looks for attack patterns in firewall and authentication logs. I wrote it to practise correlating two things I worked with during my network security training: rule-base hygiene on the firewall side, and spotting brute-force and scanning activity in logs.

Python 3.8+ only, no third-party packages.

## What it does

**ACL rule auditor** (Cisco extended ACL syntax and `iptables`/`iptables-save` rules)

- Flags `permit ip any any` style rules that allow everything.
- Flags SSH (22), Telnet (23), RDP (3389), PostgreSQL (5432) and MySQL (3306) opened to `any` or to public address space. RFC1918 sources are treated as trusted.
- Finds shadowed rules (an earlier rule with the opposite action already matches all of their traffic) and redundant rules (an earlier rule with the same action already covers them).
- Warns when the ACL does not end with an explicit `deny ip any any` and no drop policy is defined.

**Security log analyzer** (syslog timestamps, `SRC=`/`DST=`/`DPT=` firewall lines, sshd messages)

- SSH/RDP brute-force: counts failed logins per source IP inside a sliding time window (default: 8 failures in 60 seconds).
- Port scans: tracks the distinct destination ports each source was blocked on inside a window (default: 15 ports in 120 seconds). A scan touching 3 or more hosts is labelled horizontal, otherwise vertical.
- Repeated blocked egress: internal hosts that keep getting denied on the same outbound destination. If the attempts arrive at a near-constant interval it is marked as possible beaconing.

Every finding gets a severity (CRITICAL, HIGH, MEDIUM, LOW). The overall risk score is the weighted sum of severities (CRITICAL 20, HIGH 10, MEDIUM 4, LOW 1), capped at 100.

## Usage

```bash
python3 netguard_acl.py --acl samples/firewall.rules --log samples/network_events.log
python3 netguard_acl.py --acl samples/firewall.rules --log samples/network_events.log --json-out report.json
python3 netguard_acl.py --log samples/network_events.log --bf-threshold 5 --bf-window 30
```

| Option | Description |
| --- | --- |
| `--acl FILE` | ACL rules file |
| `--log FILE` | syslog / firewall / auth log |
| `--json-out FILE` | write a structured JSON report (for SIEM or ticketing) |
| `--brief` | one line per finding |
| `--bf-threshold N`, `--bf-window S` | brute-force threshold and window |
| `--scan-ports N`, `--scan-window S` | port-scan distinct-port threshold and window |
| `--egress-threshold N` | blocked outbound attempts before flagging |
| `--no-color`, `--color` | control ANSI colors |

Exit code is `2` when at least one CRITICAL finding exists, otherwise `0`, so it can be used in a scheduled check.

## Sample output

```
[1] ACL Rule Audit  -  samples/firewall.rules  (16 rules parsed)
------------------------------------------------------------------------------
  [CRITICAL] Rule 50: 23/Telnet permitted from the Internet (any)
  [CRITICAL] Rule 90: permit ANY -> ANY (ip) allows all traffic
  [HIGH]     Rule 30: 22/SSH permitted from the Internet (any)
  ...
  [MEDIUM]   Rule 100 is shadowed by rule 30
  [MEDIUM]   No explicit default-deny at the end of the ACL

[2] Security Log Analysis  -  samples/network_events.log  (233 events parsed)
------------------------------------------------------------------------------
  [CRITICAL] SSH brute-force from 203.0.113.77: 24 failures in 57s
  [HIGH]     Vertical port scan from 198.51.100.23: 25 distinct ports in 47s
  [HIGH]     Repeated blocked egress: 10.30.12.41 -> 185.220.101.47:4444 (14 attempts)
```

## How it works

- Addresses are normalised to `ipaddress.IPv4Network` objects, including Cisco wildcard masks. A rule shadows a later one only if its protocol matches (or is `ip`), the later source and destination are subnets of the earlier ones (`subnet_of`), and the later port range sits inside the earlier one.
- Brute-force detection keeps a `collections.deque` per source IP. Each new failure is appended, failures older than the window are popped from the left, and the largest window size is compared with the threshold.
- Port-scan detection uses the same sliding window plus a counter of destination ports, so the number of distinct ports in the window is just the size of the counter.
- Blocked egress attempts are grouped by (source, destination, port); the gaps between consecutive attempts are checked for a regular interval.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- IPv4 only.
- Cisco object-groups and named port operators other than `eq`, `range`, `gt`, `lt` are not expanded.
- Log formats other than the ones above need a small parser change.

## Layout

```
netguard_acl.py          main script
samples/firewall.rules   16-rule sample ACL with intentional misconfigurations
samples/network_events.log
tests/test_netguard_acl.py
```

---
Naif Aldossari — naif-aldossari
