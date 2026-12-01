"""Restore an answer from a mapping table supplied by another party.

A model that pseudonymizes returns a table (original, placeholder). Replacing
placeholders by string is enough for names. For IPv4 ranges it is not: the
worker computes values that are in no table (a subnet, a broadcast address).
Those are translated by their offset inside the placeholder range they fall
in, which is only correct if the other party kept each range's prefix length.
A range wider than anything in the table (a summary route) is translated only
when every range it contains agrees on the original block.
"""
from __future__ import annotations

import ipaddress
import re

from .core import IPV4


def restore_from_table(text: str, mapping: list[dict]) -> str:
    pairs = [(str(m["placeholder"]), str(m["original"])) for m in mapping
             if isinstance(m, dict) and m.get("placeholder") and m.get("original")]
    ranges = []
    for placeholder, original in pairs:
        try:
            mapped_net = ipaddress.ip_network(placeholder, strict=True)
            original_net = ipaddress.ip_network(original, strict=True)
        except ValueError:
            continue
        if "/" in placeholder and mapped_net.prefixlen == original_net.prefixlen:
            ranges.append((mapped_net, original_net))
    exact = dict(pairs)

    def wider(candidate: ipaddress.IPv4Network, token: str) -> str:
        """A range wider than anything in the table, such as a summary route.

        It can be translated only if the table is prefix-preserving at that width:
        every placeholder range it contains must come from the same original block
        of that width. If the ranges disagree, the token is left as it is.
        """
        contained = [(m, o) for m, o in ranges if m.subnet_of(candidate)]
        if "/" not in token or not contained:
            return token
        blocks = {o.supernet(new_prefix=candidate.prefixlen) for _, o in contained if o.prefixlen >= candidate.prefixlen}
        return str(blocks.pop()) if len(blocks) == 1 else token

    def ip_token(match: re.Match) -> str:
        token = match.group(0)
        if token in exact:
            return exact[token]
        try:
            interface = ipaddress.ip_interface(token)
        except ValueError:
            return token
        is_range = "/" in token and int(interface.ip) & int(interface.network.hostmask) == 0
        candidate = interface.network if is_range else ipaddress.ip_network(f"{interface.ip}/32")
        inside = [(m, o) for m, o in ranges if candidate.subnet_of(m)]
        if not inside:
            return wider(candidate, token)
        mapped_net, original_net = max(inside, key=lambda pair: pair[0].prefixlen)
        address = ipaddress.IPv4Address(int(original_net.network_address) + int(interface.ip) - int(mapped_net.network_address))
        return f"{address}/{interface.network.prefixlen}" if "/" in token else str(address)

    text = re.sub(IPV4, ip_token, text)
    for placeholder, original in sorted(pairs, key=lambda pair: len(pair[0]), reverse=True):
        if not re.fullmatch(IPV4, placeholder):
            text = text.replace(placeholder, original)
    return text
