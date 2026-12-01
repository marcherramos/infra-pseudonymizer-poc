"""Local pseudonymizer for technical text: replace what identifies the organisation,
keep what a model needs in order to reason, and put the originals back in the answer.

Two mechanisms, chosen by the kind of value:

* **A keyed function** for IPv4 addresses and networks (`ipmap.IPv4Mapper`).
  The inverse is computed, so a value the model derives can be restored even
  though it was never sent. A range that appears in the text is moved as a
  whole by that function, and addresses inside it keep their offset, so that
  arithmetic the model does inside the range translates back exactly.
* **A vault** for names: organisation terms, domains, host labels, e-mail
  users, cloud account ids. The vault is a local JSON file and never leaves
  the machine. Pseudonyms are derived from the key, so they are stable across
  runs of the same project.

Secrets (keys, tokens) are redacted and never restored.

Standard library only.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .ipmap import IPv4Mapper

IPV4 = r"(?<![\d.vV])(?<!ersion )(?<!ERSION )(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:/(?:3[0-2]|[12]?\d)(?!\d|\.\d|/\d))?(?!\d|\.\d)"
EMAIL = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
AWS_ACCOUNT_IN_ARN = r"(?<=:)\d{12}(?=:)"
AWS_ACCOUNT_LABELLED = r"(?i)(account(?:[ _-]?id)?s?[\"':=\[ ]{1,5})(\d{12})(?!\d)"
SECRETS = [
    ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
    ("bearer-token", r"(?i)(?<=bearer )[A-Za-z0-9._~+/-]{20,}=*"),
]
# name = value, where the name says the value is a secret. The name is kept, the value is not.
SECRET_ASSIGNMENT = (r"(?i)\b(password|passwd|pwd|secret|client[_-]?secret|api[_-]?key|access[_-]?token|auth[_-]?token)"
                     r"(\s*[=:]\s*[\"']?)([^\s\"',;]+)")
# A network written the old way: address, then a dotted netmask.
DOTTED_NETWORK = (r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})\s+(?:mask\s+|netmask\s+)?"
                  r"(255\.(?:\d{1,3}\.){2}\d{1,3})(?![\d.])")
# Host name parts that describe a role or an environment and identify nobody.
GENERIC_LABELS = {
    "prod", "production", "stg", "stage", "staging", "dev", "development", "test", "qa", "uat", "sandbox",
    "api", "app", "web", "www", "db", "sql", "cache", "redis", "queue", "mq", "kafka", "lb", "gw", "gateway",
    "proxy", "vpn", "bastion", "jump", "mail", "smtp", "ns", "dns", "ntp", "ldap", "auth", "sso", "git", "ci",
    "build", "monitor", "metrics", "logs", "grafana", "k8s", "kube", "node", "worker", "master", "etcd",
    "internal", "int", "ext", "public", "private", "corp", "svc", "service", "admin", "backup", "storage",
    "eu", "us", "ap", "west", "east", "north", "south", "central", "a", "b", "c",
}
# Consonants only, so that a generated pseudonym is never an ordinary word.
ALPHABET = "bcdfghjkmnpqrstvwz"


def _case_like(model: str, text: str) -> str:
    if model.isupper():
        return text.upper()
    if model[:1].isupper():
        return text[:1].upper() + text[1:]
    return text


def _restore_case(pseudonym: str, original: str) -> str:
    """`company1` -> lower case, `COMPANY1` -> upper case, anything else -> as configured."""
    if pseudonym.islower():
        return original.lower()
    if pseudonym.isupper():
        return original.upper()
    return original


@dataclass
class Project:
    """What is known in advance about the organisation. This is the deny-list."""
    key: bytes
    terms: list[str] = field(default_factory=list)             # organisation and product names
    internal_domains: list[str] = field(default_factory=list)  # DNS suffixes that belong to it
    detected_terms: list[str] = field(default_factory=list)    # added at run time by a detector


class Vault:
    """Local two-way table for names. `kinds[kind][original] = pseudonym`."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path
        self.kinds: dict[str, dict[str, str]] = {}
        if path and path.is_file():
            self.kinds = json.loads(path.read_text(encoding="utf-8"))

    def get(self, kind: str, original: str) -> str | None:
        return self.kinds.get(kind, {}).get(original)

    def put(self, kind: str, original: str, pseudonym: str) -> None:
        self.kinds.setdefault(kind, {})[original] = pseudonym

    def taken(self, kind: str) -> set[str]:
        return set(self.kinds.get(kind, {}).values())

    def reverse(self) -> dict[str, str]:
        """pseudonym -> original, for every kind."""
        return {pseudo: original for table in self.kinds.values() for original, pseudo in table.items()}

    def save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.kinds, indent=2, sort_keys=True) + "\n", encoding="utf-8")


class LeakError(RuntimeError):
    """Raised instead of sending text that still contains a known original."""


class Pseudonymizer:
    def __init__(self, project: Project, vault: Vault | None = None, ipv4: str = "all") -> None:
        """`ipv4` says which addresses this pseudonymizer handles: "all", or only the "public"
        ones. Public addresses identify their owner on their own (WHOIS, routing tables), so
        they are always handled here; private ranges can be left for another party to transform."""
        if ipv4 not in ("all", "public"):
            raise ValueError("ipv4 must be 'all' or 'public'")
        self.ipv4 = ipv4
        self.project = project
        self.vault = vault or Vault()
        self.ips = IPv4Mapper(project.key)
        self.seen: set[str] = set()  # originals replaced so far: the canaries for the leak check
        self.warnings: list[str] = []  # things the caller should know before sending the text

    # ---- deriving pseudonyms -------------------------------------------------

    def _digest(self, kind: str, value: str, salt: int = 0) -> bytes:
        return hmac.new(self.project.key, f"{kind}|{value}|{salt}".encode(), hashlib.sha256).digest()

    def _token(self, kind: str, value: str, length: int = 4, salt: int = 0) -> str:
        digest = self._digest(kind, value, salt)
        return "".join(ALPHABET[b % len(ALPHABET)] for b in digest[:length])

    def _name(self, kind: str, original: str, make) -> str:
        """Return the stable pseudonym of `original`, creating it on first use."""
        known = self.vault.get(kind, original)
        if known:
            return known
        taken = self.vault.taken(kind)
        salt = 0
        while True:
            candidate = make(salt)
            if candidate not in taken:
                break
            salt += 1
        self.vault.put(kind, original, candidate)
        return candidate

    def _numbered(self, kind: str, original: str, label: str) -> str:
        return self._name(kind, original, lambda salt: f"{label}{len(self.vault.kinds.get(kind, {})) + 1 + salt}")

    def _term(self, term: str, label: str = "company") -> str:
        known = self.project.terms + self.project.detected_terms
        canonical = next((t for t in known if t.lower() == term.lower()), term)
        return self._numbered("term", canonical, label)

    def _domain(self, domain: str) -> str:
        return self._numbered("domain", domain.lower(), "corp") + ".example"

    def _label(self, label: str) -> str:
        """One DNS label. Role and environment words and digits are kept; the rest is replaced."""
        parts = re.split(r"(-|\d+)", label)
        out = []
        for part in parts:
            if not part or part == "-" or part.isdigit() or part.lower() in GENERIC_LABELS:
                out.append(part)
            else:
                out.append(self._name("label", part.lower(),
                                      lambda salt, p=part: "x" + self._token("label", p.lower(), 4, salt)))
        return "".join(out)

    def _account(self, account: str) -> str:
        def make(salt: int) -> str:  # twelve digits, never starting with zero
            return str(int.from_bytes(self._digest("account", account, salt)[:8], "big") % (9 * 10**11) + 10**11)
        return self._name("account", account, make)

    # ---- pseudonymizing ------------------------------------------------------

    def _replace(self, pattern: str, text: str, func, flags: int = 0) -> str:
        def wrapper(match: re.Match) -> str:
            original = match.group(0)
            replacement = func(original)
            if replacement != original:
                self.seen.add(original)
            return replacement
        return re.sub(pattern, wrapper, text, flags=flags)

    def _fqdn(self, fqdn: str) -> str:
        lower = fqdn.lower()
        for domain in sorted(self.project.internal_domains, key=len, reverse=True):
            if lower == domain.lower():
                return self._domain(domain)
            if lower.endswith("." + domain.lower()):
                host = fqdn[: -len(domain) - 1]
                labels = [self._label(label) for label in host.split(".")]
                return ".".join(labels + [self._domain(domain)])
        return fqdn

    def _email(self, email: str) -> str:
        user, _, domain = email.partition("@")
        mapped_domain = self._fqdn(domain)
        if mapped_domain == domain:
            return email  # third-party address: not ours to rename, and not a canary by rule
        pseudonym = self._name("user", user.lower(), lambda salt: "user-" + self._token("user", user.lower(), 4, salt))
        return f"{pseudonym}@{mapped_domain}"

    def pseudonymize(self, text: str) -> str:
        for name, pattern in SECRETS:
            text = self._replace(pattern, text, lambda _m, n=name: f"[REDACTED:{n}]", flags=re.S)
        text = re.sub(SECRET_ASSIGNMENT, self._secret_assignment, text)
        text = self._replace(EMAIL, text, self._email)
        if self.project.internal_domains:
            suffixes = "|".join(re.escape(d) for d in sorted(self.project.internal_domains, key=len, reverse=True))
            text = self._replace(rf"(?i)(?<![\w.-])(?:[a-z0-9-]+\.)*(?:{suffixes})(?![\w-])", text, self._fqdn)
        text = self._replace(AWS_ACCOUNT_IN_ARN, text, self._account)
        text = re.sub(AWS_ACCOUNT_LABELLED, self._labelled_account, text)
        self._register_blocks(text)
        text = self._replace(IPV4, text, self._ip)
        for term in sorted(self.project.terms, key=len, reverse=True):
            text = self._replace(rf"(?i){re.escape(term)}", text, lambda m: _case_like(m, self._term(m)))
        for term in sorted(self.project.detected_terms, key=len, reverse=True):
            text = self._replace(rf"(?i){re.escape(term)}", text, lambda m: _case_like(m, self._term(m, "entity")))
        return text

    # ---- addresses -----------------------------------------------------------
    #
    # A range that appears in the text becomes a "block". The block as a whole is
    # moved by the keyed function, so where it sits is hidden and its relation to
    # every other block is preserved. Inside a block nothing is shuffled: an
    # address keeps its offset from the start of the block.
    #
    # That is a deliberate trade. Shuffling inside the block would hide its inner
    # layout as well, but then arithmetic done by the model (the second /22 of
    # this /20, the address after that one, the broadcast address) would not
    # translate back to the right originals. Keeping offsets makes every such
    # derived value come back exactly, and consistent with the hosts that were
    # sent. What is given up: the layout inside a block is visible; its location
    # is not.

    def _warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def _ranges_in(self, text: str) -> set:
        """Ranges the text talks about: CIDR tokens, and an address followed by a dotted netmask."""
        found = set()
        for token in re.findall(IPV4, text):
            if "/" in token:
                found.add(ipaddress.ip_interface(token).network)
        for address, mask in re.findall(DOTTED_NETWORK, text):
            try:
                found.add(ipaddress.ip_network(f"{address}/{mask}", strict=False))
            except ValueError:
                continue  # not a contiguous netmask
        return found

    def _register_blocks(self, text: str) -> None:
        """Learn which ranges the text talks about, before replacing anything."""
        blocks = self.vault.kinds.setdefault("block", {})
        singles = self.vault.kinds.get("single", {})
        known = [ipaddress.ip_network(original) for original in blocks]
        for net in sorted(self._ranges_in(text), key=lambda n: n.prefixlen):  # widest first
            if net.prefixlen in (0, 32) or (self.ipv4 == "public" and not net.network_address.is_global):
                continue
            if str(net) in blocks or any(net.subnet_of(k) for k in known):
                continue
            if self.ips.is_fixed_block(net):
                # A whole private block (10.0.0.0/8 and the like) or a range that is never changed
                # cannot be relocated. Addresses inside it are still hidden, so it is not a block.
                if self.ips.is_whole_private_block(net):
                    self._warn(f"{net} is a whole private block and cannot be moved. Addresses inside it are "
                               "still replaced, but anything a model computes relative to the whole block "
                               "(its broadcast address, its subnets) will not translate back consistently.")
                continue
            if any(k.subnet_of(net) for k in known):
                raise ValueError(
                    f"{net} contains a range that was already sent. Its placeholder is fixed, so the wider "
                    "range cannot be laid out consistently. Send the widest ranges first, or all in one text.")
            inside = [a for a in singles if ipaddress.ip_address(a) in net]
            if inside:
                raise ValueError(
                    f"{net} contains {inside[0]}, which was already sent on its own and has a placeholder "
                    "that does not fit the range. Send ranges before the addresses inside them, or together.")
            mapped = self.ips.map_network(str(net))
            if mapped == str(net):
                self._warn(f"{net} could not be moved: its private block leaves it too few positions, and the "
                           "key happened to keep it where it is. It is sent as it is.")
            blocks[str(net)] = mapped
            known.append(net)

    def _translate(self, token: str, forward: bool) -> str:
        try:
            interface = ipaddress.ip_interface(token)
        except ValueError:
            return token
        address = int(interface.ip)
        for original, pseudo in self.vault.kinds.get("block", {}).items():
            source, target = ipaddress.ip_network(original), ipaddress.ip_network(pseudo)
            if not forward:
                source, target = target, source
            if not int(source.network_address) <= address <= int(source.broadcast_address):
                continue
            if ("/" in token and interface.network.prefixlen < source.prefixlen
                    and interface.ip == interface.network.network_address):
                break  # a network wider than the block it starts in: a summary route, handled by the function
            moved = ipaddress.IPv4Address(int(target.network_address) + address - int(source.network_address))
            return f"{moved}/{interface.network.prefixlen}" if "/" in token else str(moved)
        return self.ips.map_token(token) if forward else self.ips.unmap_token(token)

    def _ip(self, token: str) -> str:
        if self.ipv4 == "public" and not self._is_public(token):
            return token
        mapped = self._translate(token, forward=True)
        if mapped != token:
            self.seen.update({token, token.split("/")[0]})  # the bare address is a canary as well
            if not self._in_block(token):
                self.vault.put("single", token.split("/")[0], mapped.split("/")[0])
        return mapped

    def _in_block(self, token: str) -> bool:
        address = ipaddress.ip_interface(token).ip
        return any(address in ipaddress.ip_network(original) for original in self.vault.kinds.get("block", {}))

    @staticmethod
    def _is_public(token: str) -> bool:
        try:
            return ipaddress.ip_interface(token).ip.is_global
        except ValueError:
            return False

    def _restore_ip(self, token: str) -> str:
        """Translate an IPv4 token of the answer back.

        Inside a block that was sent: by offset, whether the token was sent or was
        computed by the model. Outside every block (a summary route wider than what
        was sent, a lone address): through the inverse of the keyed function.
        """
        if self.ipv4 == "public" and not self._is_public(token):
            return token  # not ours: another party transformed the private ranges
        return self._translate(token, forward=False)

    def _secret_assignment(self, match: re.Match) -> str:
        self.seen.add(match.group(3))
        return f"{match.group(1)}{match.group(2)}[REDACTED:secret]"

    def _labelled_account(self, match: re.Match) -> str:
        self.seen.add(match.group(2))
        return match.group(1) + self._account(match.group(2))

    def add_detected(self, terms: list[str]) -> None:
        """Add what a detector found. These get neutral `entityN` pseudonyms."""
        known = {t.lower() for t in self.project.terms + self.project.detected_terms}
        for term in terms:
            if isinstance(term, str) and len(term.strip()) >= 3 and term.lower() not in known:
                self.project.detected_terms.append(term.strip())
                known.add(term.lower())

    # ---- checking ------------------------------------------------------------

    def leaks(self, text: str, extra_canaries: list[str] | None = None) -> list[str]:
        """Known originals that still appear in `text`."""
        canaries = (set(self.seen) | set(self.project.terms) | set(self.project.detected_terms)
                    | set(self.project.internal_domains) | set(extra_canaries or []))
        for kind in ("account", "single", "block", "domain", "term"):  # replaced in an earlier session
            for original, pseudonym in self.vault.kinds.get(kind, {}).items():
                if original != pseudonym:
                    canaries.add(original)
        lowered = text.lower()
        return sorted(c for c in canaries if c and c.lower() in lowered and not self._harmless(c))

    def _harmless(self, canary: str) -> bool:
        """An address that is never changed by design (documentation range, netmask) is not a leak."""
        return bool(re.fullmatch(IPV4, canary)) and self.ips.is_untouched(canary)

    def guard(self, text: str) -> str:
        """Fail closed: refuse to hand over text that still contains a known original."""
        found = self.leaks(text)
        if found:
            raise LeakError(f"{len(found)} original value(s) still present: {', '.join(found[:5])}")
        return text

    # ---- restoring -----------------------------------------------------------

    def restore(self, text: str) -> str:
        """Put the originals back. Names come from the vault; addresses are computed."""
        domains = {pseudo + ".example": original for original, pseudo in self.vault.kinds.get("domain", {}).items()}
        for pseudo in sorted(domains, key=len, reverse=True):
            text = re.sub(rf"(?i)(?<![\w-]){re.escape(pseudo)}(?![\w-])", lambda _m, o=domains[pseudo]: o, text)
        for kind in ("user", "label", "account"):
            table = self.vault.kinds.get(kind, {})
            for original, pseudo in sorted(table.items(), key=lambda item: len(item[1]), reverse=True):
                text = re.sub(rf"(?i)(?<![a-z]){re.escape(pseudo)}(?![a-z])", lambda _m, o=original: o, text)
        terms = {pseudo.lower(): original for original, pseudo in self.vault.kinds.get("term", {}).items()}

        def term(match: re.Match) -> str:
            label, digits = match.group(1), match.group(2)
            for cut in range(len(digits), 0, -1):  # the longest number that is a known pseudonym
                original = terms.get(label.lower() + digits[:cut])
                if original:
                    return _restore_case(label, original) + digits[cut:]
            return match.group(0)

        text = re.sub(r"(?i)(company|entity)(\d+)", term, text)
        return re.sub(IPV4, lambda m: self._restore_ip(m.group(0)), text)
