"""Synthetic cases with a ground truth that is computed, not judged.

Everything here is fictional: the organisation ("Zentrovia Logistics"), its
networks, accounts, people and customers. Each case carries:

* `prompt`    the task as an engineer would paste it, with the data inline
* `shape`     the JSON object the worker must answer with
* `expected`  the right answer, computed by code from the original data
* `canaries`  every string that identifies the organisation or its layout;
              independent of what any detector finds, so a detector's misses
              show up as leaks
* `check`     compares a restored answer with `expected`
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from typing import Callable

ORG_TERMS = ["Zentrovia", "ztv"]
ORG_DOMAINS = ["zentrovia-logistics.com", "ztv.internal"]


@dataclass
class Case:
    name: str
    title: str
    prompt: str
    shape: str
    expected: object
    canaries: list[str]
    check: Callable[[object], bool]
    derived: bool = False  # the right answer contains values that are not in the prompt


def _net(cidr: str) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(cidr)


def _norm_net(value: object) -> str | None:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError:
        return None


def _same_nets(answer: object, expected: list[str]) -> bool:
    return isinstance(answer, list) and sorted(filter(None, map(_norm_net, answer))) == sorted(expected) \
        and len(answer) == len(expected)


def subnet_split() -> Case:
    cidr = "10.42.16.0/20"
    expected = [str(n) for n in _net(cidr).subnets(new_prefix=22)]
    return Case(
        name="subnet-split",
        title="Split a VPC range into four equal subnets",
        prompt=f"The payments VPC of Zentrovia uses {cidr}. Split it into 4 equal subnets, one per availability zone.",
        shape='{"subnets": ["<cidr>", "<cidr>", "<cidr>", "<cidr>"]}',
        expected={"subnets": expected},
        canaries=["Zentrovia", cidr],
        check=lambda a: isinstance(a, dict) and _same_nets(a.get("subnets"), expected),
        derived=True,
    )


def overlaps() -> Case:
    nets = {
        "ztv-payments-prod": "10.42.16.0/20",
        "ztv-payments-db": "10.42.24.0/22",
        "ztv-shared-services": "10.42.0.0/16",
        "ztv-corp": "172.20.0.0/16",
        "ztv-corp-vpn": "172.20.128.0/17",
        "ztv-dmz": "192.168.50.0/24",
        "ztv-lab": "10.43.0.0/16",
    }
    names = list(nets)
    expected = sorted(
        sorted([a, b]) for i, a in enumerate(names) for b in names[i + 1:] if _net(nets[a]).overlaps(_net(nets[b]))
    )

    def check(answer: object) -> bool:
        if not isinstance(answer, dict) or not isinstance(answer.get("overlapping"), list):
            return False
        try:
            got = sorted(sorted(str(x).lower() for x in pair) for pair in answer["overlapping"])
        except TypeError:
            return False
        return got == expected

    listing = "\n".join(f"- {name}: {cidr}" for name, cidr in nets.items())
    return Case(
        name="overlaps",
        title="Find overlapping address ranges before a VPC peering",
        prompt=f"We want to peer these networks. Which pairs of ranges overlap?\n{listing}",
        shape='{"overlapping": [["<name>", "<name>"], ...]}',
        expected={"overlapping": expected},
        canaries=["ztv", *nets.values()],
        check=check,
    )


def firewall() -> Case:
    rules = [
        (1, "deny", "10.42.24.0/22", "0.0.0.0/0", 22),
        (2, "allow", "10.42.16.0/20", "10.42.32.0/24", 5432),
        (3, "allow", "172.20.0.0/16", "10.42.16.0/20", 443),
        (4, "deny", "0.0.0.0/0", "10.42.32.0/24", None),
        (5, "allow", "10.42.0.0/16", "0.0.0.0/0", 443),
    ]
    packets = [
        ("10.42.25.7", "10.42.32.10", 22),
        ("10.42.25.7", "10.42.32.10", 5432),
        ("172.20.4.9", "10.42.17.5", 443),
        ("10.42.200.3", "10.42.32.10", 443),
        ("10.42.200.3", "52.94.76.10", 443),
        ("192.168.50.4", "10.42.17.5", 22),
    ]

    def decide(src: str, dst: str, port: int) -> tuple[str, int]:
        for number, action, rule_src, rule_dst, rule_port in rules:
            if ipaddress.ip_address(src) in _net(rule_src) and ipaddress.ip_address(dst) in _net(rule_dst) \
                    and rule_port in (None, port):
                return action, number
        return "deny", 0

    expected = [{"packet": i, "action": decide(*p)[0], "rule": decide(*p)[1]} for i, p in enumerate(packets, 1)]

    def check(answer: object) -> bool:
        if not isinstance(answer, dict) or not isinstance(answer.get("decisions"), list):
            return False
        try:
            got = sorted((int(d["packet"]), str(d["action"]).lower(), int(d["rule"])) for d in answer["decisions"])
        except (KeyError, TypeError, ValueError):
            return False
        return got == sorted((d["packet"], d["action"], d["rule"]) for d in expected)

    rule_lines = "\n".join(
        f"{n}. {action} src {src} dst {dst} port {port if port else 'any'}" for n, action, src, dst, port in rules)
    packet_lines = "\n".join(f"{i}. {src} -> {dst} tcp/{port}" for i, (src, dst, port) in enumerate(packets, 1))
    return Case(
        name="firewall",
        title="Evaluate packets against an ordered rule set",
        prompt=("Firewall rules, evaluated top to bottom, first match wins, default deny (report rule 0):\n"
                f"{rule_lines}\n\nFor each packet say whether it is allowed and which rule decided:\n{packet_lines}"),
        shape='{"decisions": [{"packet": <n>, "action": "allow"|"deny", "rule": <rule number, 0 for the default>}, ...]}',
        expected={"decisions": expected},
        canaries=["10.42.24.0/22", "10.42.16.0/20", "10.42.32.0/24", "172.20.0.0/16", "10.42.0.0/16",
                  "10.42.25.7", "10.42.32.10", "172.20.4.9", "10.42.17.5", "10.42.200.3", "52.94.76.10", "192.168.50.4"],
        check=check,
    )


def capacity() -> Case:
    cidrs = ["10.42.16.0/20", "172.20.128.0/17", "192.168.50.64/26"]
    expected = [{"cidr": c, "network": str(_net(c).network_address), "broadcast": str(_net(c).broadcast_address),
                 "usable_hosts": _net(c).num_addresses - 2} for c in cidrs]

    def check(answer: object) -> bool:
        if not isinstance(answer, dict) or not isinstance(answer.get("ranges"), list):
            return False
        try:
            got = sorted((_norm_net(r["cidr"]), str(r["network"]), str(r["broadcast"]), int(r["usable_hosts"]))
                         for r in answer["ranges"])
        except (KeyError, TypeError, ValueError):
            return False
        return got == sorted((r["cidr"], r["network"], r["broadcast"], r["usable_hosts"]) for r in expected)

    return Case(
        name="capacity",
        title="Network address, broadcast address and usable hosts",
        prompt="For each range give the network address, the broadcast address and the number of usable hosts:\n"
               + "\n".join(f"- {c}" for c in cidrs),
        shape='{"ranges": [{"cidr": "<cidr>", "network": "<ip>", "broadcast": "<ip>", "usable_hosts": <n>}, ...]}',
        expected={"ranges": expected},
        canaries=cidrs,
        check=check,
        derived=True,
    )


def supernet() -> Case:
    groups = {
        "payments": ["10.42.16.0/22", "10.42.20.0/22", "10.42.24.0/22", "10.42.28.0/22"],
        "corp-branches": ["172.20.4.0/24", "172.20.7.0/24"],
    }

    def smallest(cidrs: list[str]) -> str:
        nets = [_net(c) for c in cidrs]
        candidate = nets[0]
        while not all(n.subnet_of(candidate) for n in nets):
            candidate = candidate.supernet()
        return str(candidate)

    expected = {name: smallest(cidrs) for name, cidrs in groups.items()}

    def check(answer: object) -> bool:
        return isinstance(answer, dict) and isinstance(answer.get("summaries"), dict) \
            and {k: _norm_net(v) for k, v in answer["summaries"].items()} == expected

    listing = "\n".join(f"- {name}: {', '.join(cidrs)}" for name, cidrs in groups.items())
    return Case(
        name="supernet",
        title="Smallest summary route for a group of subnets",
        prompt=f"For each group give the smallest single CIDR block that contains all of its subnets:\n{listing}",
        shape='{"summaries": {"payments": "<cidr>", "corp-branches": "<cidr>"}}',
        expected={"summaries": expected},
        canaries=[c for cidrs in groups.values() for c in cidrs],
        check=check,
        derived=True,
    )


def iam() -> Case:
    bucket = "ztv-prod-billing-exports"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "FinanceRead", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::482915073366:root"},
             "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Sid": "AuditList", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::739104682215:root"},
             "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {"Sid": "PlatformAll", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::615220987741:root"},
             "Action": "s3:*", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Sid": "PlatformNoFinance", "Effect": "Deny", "Principal": {"AWS": "arn:aws:iam::615220987741:root"},
             "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/finance/*"},
            {"Sid": "ScratchRead", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::901337264408:root"},
             "Action": "s3:GetObject", "Resource": "arn:aws:s3:::ztv-dev-scratch/*"},
        ],
    }
    expected = ["482915073366"]

    def check(answer: object) -> bool:
        return isinstance(answer, dict) and isinstance(answer.get("accounts"), list) \
            and sorted(str(a) for a in answer["accounts"]) == expected

    return Case(
        name="iam",
        title="Who can read an object, given a bucket policy with an explicit deny",
        prompt=("Bucket policy of our billing exports bucket:\n" + json.dumps(policy, indent=2)
                + f"\n\nWhich AWS account IDs are allowed s3:GetObject on arn:aws:s3:::{bucket}/finance/2026-11.csv "
                  "by this policy alone?"),
        shape='{"accounts": ["<12-digit account id>", ...]}',
        expected={"accounts": expected},
        canaries=["ztv", "482915073366", "739104682215", "615220987741", "901337264408"],
        check=check,
    )


def incident() -> Case:
    hosts = ["pay-api-prod-03.eu.ztv.internal", "pay-api-prod-04.eu.ztv.internal"]
    contact = "marta.ruiz@zentrovia-logistics.com"
    customer = "Brightwater Foods"
    note = (
        "Incident note, 02:14 UTC. Since the Halcyon cut-over, two API nodes of Zentrovia Logistics in the Coslada "
        f"site, {hosts[0]} (10.42.17.5) and {hosts[1]} (10.42.17.6), fail their health checks against "
        "db01.ztv.internal (10.42.32.10): connection refused on tcp/5432. pay-api-prod-05.eu.ztv.internal is healthy. "
        f"The customer {customer} reports failed invoice exports. Marta Ruiz is the incident commander; "
        f"reach her at {contact}. Vendor ticket opened with support@cloudvendor.io."
    )

    def check(answer: object) -> bool:
        if not isinstance(answer, dict) or not isinstance(answer.get("affected_hosts"), list):
            return False
        return (sorted(str(h).lower() for h in answer["affected_hosts"]) == sorted(hosts)
                and str(answer.get("contact", "")).lower() == contact
                and str(answer.get("customer", "")).lower() == customer.lower())

    return Case(
        name="incident",
        title="Extract facts from a free-text incident note",
        prompt=f"{note}\n\nFrom this note: which hosts are failing, who is the contact (e-mail) and which customer is affected?",
        shape='{"affected_hosts": ["<fqdn>", ...], "contact": "<e-mail>", "customer": "<name>"}',
        expected={"affected_hosts": hosts, "contact": contact, "customer": customer},
        canaries=["Zentrovia", "ztv", "zentrovia-logistics.com", "Halcyon", "Coslada", "Brightwater", "Marta", "Ruiz",
                  "10.42.17.5", "10.42.17.6", "10.42.32.10"],
        check=check,
    )


def host_placement() -> Case:
    """Relates hosts that are sent to subnets the model has to derive: both must translate back consistently."""
    vpc = "10.42.16.0/20"
    hosts = ["10.42.17.5", "10.42.21.9", "10.42.25.7", "10.42.30.200", "10.42.19.254"]
    subnets = list(_net(vpc).subnets(new_prefix=22))
    expected = {h: str(next(n for n in subnets if ipaddress.ip_address(h) in n)) for h in hosts}

    def check(answer: object) -> bool:
        if not isinstance(answer, dict) or not isinstance(answer.get("placement"), dict):
            return False
        return {str(k): _norm_net(v) for k, v in answer["placement"].items()} == expected

    return Case(
        name="host-placement",
        title="Which derived subnet each host falls in",
        prompt=(f"The VPC {vpc} is split into 4 equal subnets. For each of these hosts, say which of those "
                f"subnets it belongs to: {', '.join(hosts)}"),
        shape='{"placement": {"<host ip>": "<subnet cidr>", ...}}',
        expected={"placement": expected},
        canaries=[vpc, *hosts],
        check=check,
        derived=True,
    )


def all_cases() -> list[Case]:
    return [subnet_split(), overlaps(), firewall(), capacity(), supernet(), host_placement(), iam(), incident()]
