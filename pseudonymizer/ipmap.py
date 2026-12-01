"""Keyed, prefix-preserving, reversible mapping of IPv4 addresses.

Two addresses that share their first k bits are mapped to two addresses that
share their first k bits, and no more. Subnet containment, overlap and prefix
lengths therefore survive the mapping, which is what a model needs in order
to reason about a network without seeing the real one.

The construction is the one introduced by Crypto-PAn (Xu, Fan, Ammar and Moon,
2002): walk the address bit by bit and flip each bit according to a
pseudo-random function of the bits before it. Here the function is HMAC-SHA256
under a project key, because the Python standard library has no block cipher.

Three additions make the result usable as network data:

* **Special-purpose blocks keep their meaning.** Private ranges (RFC 1918,
  CGNAT) are permuted inside themselves: a 10.x address stays a 10.x address.
  Loopback, link-local, multicast, documentation ranges and netmask-looking
  values are not touched at all.
* **The last octet is kept.** `.1` stays `.1`, so gateway and broadcast
  conventions survive, and a bare address and the same address written with
  its prefix length map consistently.
* **Public stays public.** The bits that lead towards a special block are
  never flipped, so no public address can land in a private or reserved
  block, and the mapping remains a bijection. The cost is stated in
  docs/design.md: a public address keeps the leading bits it shares with the
  nearest special block.

The mapping is a function of the key, not a table. Anything a model derives
from mapped data (a new subnet, a summary route) can be mapped back, even
though it was never seen before.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress

BITS = 32
# The last octet is never changed: `.1` stays `.1`. Host numbering conventions
# (gateway, broadcast) keep their meaning and identify nobody on their own.
HOST_BITS_KEPT = 8

# Permuted inside their own block: membership is kept, the rest is hidden.
PERMUTED_INSIDE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
# Left exactly as they are: they identify nobody and their value carries the meaning.
UNTOUCHED = (
    "0.0.0.0/8",        # "this network", wildcard masks such as 0.0.0.255
    "127.0.0.0/8",      # loopback
    "169.254.0.0/16",   # link-local
    "192.0.0.0/24",     # IETF protocol assignments
    "192.0.2.0/24",     # documentation (TEST-NET-1)
    "198.18.0.0/15",    # benchmarking
    "198.51.100.0/24",  # documentation (TEST-NET-2)
    "203.0.113.0/24",   # documentation (TEST-NET-3)
    "224.0.0.0/3",      # multicast, reserved, broadcast and every netmask value
)


def _nets(specs: tuple[str, ...]) -> list[ipaddress.IPv4Network]:
    return [ipaddress.ip_network(spec) for spec in specs]


class IPv4Mapper:
    """Prefix-preserving permutation of the IPv4 space under a secret key."""

    def __init__(self, key: bytes) -> None:
        if len(key) < 16:
            raise ValueError("the key must be at least 16 bytes")
        self._key = hashlib.sha256(b"ipv4-prefix-preserving|" + key).digest()
        self._untouched = _nets(UNTOUCHED)
        # A node of the address tree is (depth, bits above it). Nodes on the way
        # to a special block are protected: their bit is never flipped.
        self._protected: set[tuple[int, int]] = set()
        for net in _nets(PERMUTED_INSIDE) + self._untouched:
            base = int(net.network_address)
            for depth in range(net.prefixlen):
                self._protected.add((depth, base >> (BITS - depth) if depth else 0))
        self._cache: dict[tuple[int, int], int] = {}

    def _flip(self, depth: int, prefix: int) -> int:
        node = (depth, prefix)
        if depth >= BITS - HOST_BITS_KEPT or node in self._protected:
            return 0
        bit = self._cache.get(node)
        if bit is None:
            digest = hmac.new(self._key, depth.to_bytes(1, "big") + prefix.to_bytes(4, "big"), hashlib.sha256).digest()
            bit = self._cache[node] = digest[0] & 1
        return bit

    def _is_untouched(self, value: int) -> bool:
        address = ipaddress.IPv4Address(value)
        return any(address in net for net in self._untouched)

    def _walk(self, value: int, forward: bool) -> int:
        if self._is_untouched(value):
            return value
        original_prefix = 0
        out = 0
        for depth in range(BITS):
            bit = (value >> (BITS - 1 - depth)) & 1
            mapped = bit ^ self._flip(depth, original_prefix)
            out = (out << 1) | mapped
            # The function is always evaluated on the ORIGINAL bits seen so far.
            original_prefix = (original_prefix << 1) | (bit if forward else mapped)
        return out

    def is_untouched(self, token: str) -> bool:
        """True for values that are never changed by design: loopback, netmasks, documentation ranges."""
        return self._is_untouched(int(ipaddress.ip_interface(token).ip))

    @staticmethod
    def is_whole_private_block(net: ipaddress.IPv4Network) -> bool:
        """True for 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, or anything containing one."""
        return any(net.supernet_of(block) for block in _nets(PERMUTED_INSIDE))

    def is_fixed_block(self, net: ipaddress.IPv4Network) -> bool:
        """True for a range that can never move: a whole special block, or anything containing one."""
        specials = _nets(PERMUTED_INSIDE) + self._untouched
        return any(net.supernet_of(special) for special in specials) or any(net.subnet_of(u) for u in self._untouched)

    def map_address(self, address: str) -> str:
        return str(ipaddress.IPv4Address(self._walk(int(ipaddress.IPv4Address(address)), forward=True)))

    def unmap_address(self, address: str) -> str:
        return str(ipaddress.IPv4Address(self._walk(int(ipaddress.IPv4Address(address)), forward=False)))

    def _network(self, cidr: str, forward: bool) -> str:
        net = ipaddress.ip_network(cidr, strict=False)
        mapped = self._walk(int(net.network_address), forward)
        mask = int(net.netmask)
        return f"{ipaddress.IPv4Address(mapped & mask)}/{net.prefixlen}"

    def map_network(self, cidr: str) -> str:
        """Map a CIDR block. The prefix length is kept; the first `prefixlen` bits are mapped."""
        return self._network(cidr, forward=True)

    def unmap_network(self, cidr: str) -> str:
        return self._network(cidr, forward=False)

    def _token(self, token: str, forward: bool) -> str:
        if "/" not in token:
            return str(ipaddress.IPv4Address(self._walk(int(ipaddress.IPv4Address(token)), forward)))
        interface = ipaddress.ip_interface(token)
        if int(interface.ip) & int(interface.network.hostmask) == 0:
            return self._network(token, forward)  # a network: host bits stay zero
        mapped = self._walk(int(interface.ip), forward)  # an interface address such as 10.0.0.5/24
        return f"{ipaddress.IPv4Address(mapped)}/{interface.network.prefixlen}"

    def map_token(self, token: str) -> str:
        """Map whatever an IPv4 token is: a bare address, a network or an interface address."""
        return self._token(token, forward=True)

    def unmap_token(self, token: str) -> str:
        return self._token(token, forward=False)
