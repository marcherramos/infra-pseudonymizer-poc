"""See the pseudonymizer work on a sample, or on your own text.

    python -m pseudonymizer                       # built-in sample
    python -m pseudonymizer --term Acme --domain acme.corp notes.txt
    python -m pseudonymizer --term Acme --domain acme.corp -          # read standard input

Nothing is sent anywhere. A random key is used unless --key-file is given, so
the pseudonyms differ on every run of this demo.
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import secrets
import sys
from pathlib import Path

from .core import IPV4, SECRETS, Project, Pseudonymizer

SAMPLE = """Zentrovia incident: pay-api-prod-03.eu.ztv.internal (10.42.17.5/24) cannot reach db01.ztv.internal at 10.42.32.10.
VPC 10.42.16.0/20, peered with 172.20.0.0/16. NAT gateway 52.94.76.10. Netmask 255.255.240.0.
Bucket arn:aws:s3:::ztv-prod-billing-exports, role arn:aws:iam::482915073366:role/ZTV-Deploy.
Contact marta.ruiz@zentrovia-logistics.com. Access key AKIAIOSFODNN7EXAMPLE."""
SAMPLE_TERMS = ["Zentrovia", "ztv"]
SAMPLE_DOMAINS = ["zentrovia-logistics.com", "ztv.internal"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Pseudonymize technical text locally and show the round trip.")
    parser.add_argument("file", nargs="?", help="Text file to pseudonymize, or - for standard input (default: a sample)")
    parser.add_argument("--term", action="append", default=[], help="Organisation or product name to hide (repeatable)")
    parser.add_argument("--domain", action="append", default=[], help="DNS suffix that belongs to the organisation (repeatable)")
    parser.add_argument("--key-file", help="File with the project key (at least 16 bytes); default: a random key")
    args = parser.parse_args()

    if args.file is None:
        text, terms, domains = SAMPLE, SAMPLE_TERMS, SAMPLE_DOMAINS
    else:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        terms, domains = args.term, args.domain
    key = Path(args.key_file).read_bytes() if args.key_file else secrets.token_bytes(32)

    pseudo = Pseudonymizer(Project(key=key, terms=list(terms), internal_domains=list(domains)))
    out = pseudo.guard(pseudo.pseudonymize(text))
    print("--- original (stays on this machine)\n" + text.rstrip())
    print("\n--- what would be sent\n" + out.rstrip())
    for warning in pseudo.warnings:
        print("WARNING: " + warning)

    # Show the round trip of a derived value on the first range in the text that was relocated.
    moved = [placeholder for original, placeholder in pseudo.vault.kinds.get("block", {}).items()
             if placeholder != original and ipaddress.ip_network(placeholder).prefixlen < 31 and placeholder in out]
    ranges = sorted(moved, key=out.index)
    for sent in ranges[:1]:
        net = ipaddress.ip_interface(sent).network
        halves = [str(n) for n in net.subnets(prefixlen_diff=1)]
        print(f"\n--- a model splits {net} in two and answers")
        print("    " + ", ".join(halves))
        print("--- translated back, although those two ranges were never sent")
        print("    " + pseudo.restore(", ".join(halves)))

    restored = pseudo.restore(out)
    expected = text
    for name, pattern in SECRETS:  # the only intended difference
        expected = re.sub(pattern, f"[REDACTED:{name}]", expected, flags=re.S)
    same = restored == expected
    print("\n--- restored\n" + restored.rstrip())
    print(f"\nround trip {'exact' if same else 'DIFFERS'} (secrets are redacted on purpose and are not restored)")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
