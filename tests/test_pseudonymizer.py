"""Properties of the local pseudonymizer. No model is called.

Run with:  python -m unittest discover -s tests -v
"""
from __future__ import annotations

import ipaddress
import random
import tempfile
import unittest
from pathlib import Path

from experiment import cases as case_module
from experiment.models import first_json
from experiment.run import exposure, found, is_structure, structure_preserved, task_text
from pseudonymizer.core import LeakError, Project, Pseudonymizer, Vault
from pseudonymizer.ipmap import IPv4Mapper
from pseudonymizer.table import restore_from_table

KEY = b"unit-test-key-0123456789abcdef!!"


def as_int(address: str) -> int:
    return int(ipaddress.IPv4Address(address))


def shared_bits(a: int, b: int) -> int:
    return 32 if a == b else 32 - (a ^ b).bit_length()


def pseudonymizer(vault: Vault | None = None) -> Pseudonymizer:
    project = Project(key=KEY, terms=list(case_module.ORG_TERMS), internal_domains=list(case_module.ORG_DOMAINS))
    return Pseudonymizer(project, vault)


class IPv4MapperTests(unittest.TestCase):
    def setUp(self):
        self.mapper = IPv4Mapper(KEY)
        self.rng = random.Random(7)

    def random_pair(self) -> tuple[int, int]:
        a = self.rng.getrandbits(32)
        keep = self.rng.randrange(0, 33)  # share exactly `keep` leading bits, on average
        b = (a >> (32 - keep) << (32 - keep)) | self.rng.getrandbits(32 - keep) if keep < 32 else a
        return a, b

    def test_two_addresses_share_exactly_as_many_leading_bits_after_mapping(self):
        for _ in range(5000):
            a, b = self.random_pair()
            ma = as_int(self.mapper.map_address(str(ipaddress.IPv4Address(a))))
            mb = as_int(self.mapper.map_address(str(ipaddress.IPv4Address(b))))
            self.assertEqual(shared_bits(a, b), shared_bits(ma, mb))

    def test_mapping_is_reversible_for_any_address(self):
        for _ in range(5000):
            address = str(ipaddress.IPv4Address(self.rng.getrandbits(32)))
            self.assertEqual(self.mapper.unmap_address(self.mapper.map_address(address)), address)

    def test_private_stays_private_and_public_stays_public(self):
        for _ in range(5000):
            original = ipaddress.IPv4Address(self.rng.getrandbits(32))
            mapped = ipaddress.IPv4Address(self.mapper.map_address(str(original)))
            self.assertEqual(original.is_private, mapped.is_private, f"{original} -> {mapped}")
            self.assertEqual(original.is_global, mapped.is_global, f"{original} -> {mapped}")

    def test_each_private_block_maps_into_itself(self):
        for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"):
            net = ipaddress.ip_network(block)
            for _ in range(300):
                original = net[self.rng.randrange(net.num_addresses)]
                self.assertIn(ipaddress.IPv4Address(self.mapper.map_address(str(original))), net)

    def test_addresses_that_identify_nobody_are_left_alone(self):
        for value in ("127.0.0.1", "0.0.0.0", "0.0.0.255", "169.254.169.254", "224.0.0.5", "255.255.240.0",
                      "255.255.255.255", "192.0.2.10", "198.51.100.7", "203.0.113.9"):
            self.assertEqual(self.mapper.map_address(value), value)

    def test_a_real_address_actually_changes(self):
        changed = sum(self.mapper.map_address(a) != a for a in ("10.42.17.5", "172.20.4.9", "192.168.50.4", "52.94.76.10"))
        self.assertEqual(changed, 4)

    def test_the_last_octet_is_kept(self):
        for address in ("10.42.17.1", "172.20.4.254", "52.94.76.10"):
            self.assertEqual(self.mapper.map_address(address).split(".")[-1], address.split(".")[-1])

    def test_a_network_keeps_its_prefix_length_and_stays_a_network(self):
        for cidr in ("10.42.16.0/20", "172.20.128.0/17", "192.168.50.64/26", "52.94.0.0/15", "10.0.0.0/8"):
            mapped = ipaddress.ip_network(self.mapper.map_network(cidr))  # strict: raises if host bits are set
            self.assertEqual(mapped.prefixlen, ipaddress.ip_network(cidr).prefixlen)
            self.assertEqual(self.mapper.unmap_network(str(mapped)), cidr)

    def test_containment_and_overlap_between_networks_survive(self):
        nets = ["10.42.16.0/20", "10.42.24.0/22", "10.42.0.0/16", "172.20.0.0/16", "172.20.128.0/17",
                "192.168.50.0/24", "10.43.0.0/16", "52.94.76.0/24", "52.94.0.0/15"]
        mapped = [self.mapper.map_network(n) for n in nets]
        for i, a in enumerate(nets):
            for j, b in enumerate(nets):
                oa, ob = ipaddress.ip_network(a), ipaddress.ip_network(b)
                ma, mb = ipaddress.ip_network(mapped[i]), ipaddress.ip_network(mapped[j])
                self.assertEqual(oa.overlaps(ob), ma.overlaps(mb), f"{a} {b}")
                self.assertEqual(oa.subnet_of(ob), ma.subnet_of(mb), f"{a} {b}")

    def test_a_host_stays_inside_its_network(self):
        network, host = "10.42.16.0/20", "10.42.17.5"
        self.assertIn(ipaddress.IPv4Address(self.mapper.map_address(host)),
                      ipaddress.ip_network(self.mapper.map_network(network)))

    def test_an_address_and_the_same_address_with_its_prefix_map_consistently(self):
        self.assertEqual(self.mapper.map_token("10.42.17.5/24"), self.mapper.map_address("10.42.17.5") + "/24")

    def test_a_different_key_gives_a_different_mapping(self):
        other = IPv4Mapper(b"another-key-0123456789abcdef!!!!")
        self.assertNotEqual(self.mapper.map_address("10.42.17.5"), other.map_address("10.42.17.5"))

    def test_a_short_key_is_refused(self):
        with self.assertRaises(ValueError):
            IPv4Mapper(b"short")


class PseudonymizerTests(unittest.TestCase):
    TEXT = (
        "Zentrovia incident: host pay-api-prod-03.eu.ztv.internal (10.42.17.5/24) cannot reach db01.ztv.internal "
        "at 10.42.32.10. VPC 10.42.16.0/20, NAT 52.94.76.10, mask 255.255.240.0. "
        "Bucket arn:aws:s3:::ztv-prod-billing-exports, role arn:aws:iam::482915073366:role/ZTV-Deploy, "
        "account id 739104682215. Contact marta.ruiz@zentrovia-logistics.com, vendor support@cloudvendor.io."
    )
    ORIGINALS = ["Zentrovia", "ztv", "ZTV", "10.42.17.5", "10.42.32.10", "10.42.16.0/20", "52.94.76.10",
                 "482915073366", "739104682215", "marta.ruiz", "zentrovia-logistics.com", "pay-api"]

    def test_nothing_that_identifies_the_organisation_is_left(self):
        out = pseudonymizer().pseudonymize(self.TEXT)
        for original in self.ORIGINALS:
            self.assertNotIn(original.lower(), out.lower())

    def test_what_identifies_nobody_is_kept(self):
        out = pseudonymizer().pseudonymize(self.TEXT)
        for kept in ("255.255.240.0", "support@cloudvendor.io", "api-prod-03.eu", "db01", "arn:aws:s3:::", ":role/", "-Deploy"):
            self.assertIn(kept, out)

    def test_restoring_gives_back_the_original_text(self):
        pseudo = pseudonymizer()
        self.assertEqual(pseudo.restore(pseudo.pseudonymize(self.TEXT)), self.TEXT)

    def test_the_same_value_always_gets_the_same_pseudonym(self):
        pseudo = pseudonymizer()
        first = pseudo.pseudonymize("db01.ztv.internal 10.42.32.10 account id 739104682215")
        second = pseudo.pseudonymize("again db01.ztv.internal and 10.42.32.10, account id 739104682215")
        for token in first.split():
            if token not in ("account", "id"):
                self.assertIn(token, second)

    def test_pseudonyms_are_stable_across_runs_with_the_same_key_and_vault(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            first = pseudonymizer(Vault(path))
            out = first.pseudonymize(self.TEXT)
            first.vault.save()
            second = pseudonymizer(Vault(path))
            self.assertEqual(second.pseudonymize(self.TEXT), out)
            self.assertEqual(second.restore(out), self.TEXT)

    def test_account_ids_keep_their_format(self):
        out = pseudonymizer().pseudonymize("arn:aws:iam::482915073366:root")
        self.assertRegex(out, r"^arn:aws:iam::[1-9]\d{11}:root$")

    def test_secrets_are_redacted_and_never_come_back(self):
        pseudo = pseudonymizer()
        out = pseudo.pseudonymize("key AKIAIOSFODNN7EXAMPLE token ghp_abcdefghijklmnopqrstuvwxyz0123")
        self.assertNotIn("AKIA", out)
        self.assertNotIn("ghp_", out)
        self.assertIn("[REDACTED:aws-access-key]", out)
        self.assertNotIn("AKIA", pseudo.restore(out))

    def test_the_guard_refuses_text_that_still_contains_a_known_original(self):
        pseudo = pseudonymizer()
        pseudo.pseudonymize(self.TEXT)
        with self.assertRaises(LeakError):
            pseudo.guard("please check 10.42.17.5 again")
        with self.assertRaises(LeakError):
            pseudo.guard("ask ZENTROVIA")
        self.assertEqual(pseudo.guard("please check 10.102.1.5 at company1"), "please check 10.102.1.5 at company1")

    def test_a_term_found_by_a_detector_is_replaced_and_restored(self):
        pseudo = pseudonymizer()
        text = "Since the Halcyon cut-over, Zentrovia sees errors."
        self.assertIn("Halcyon", pseudo.pseudonymize(text))  # not on the deny-list: this is the gap
        pseudo.add_detected(["Halcyon"])
        out = pseudo.pseudonymize(text)
        self.assertNotIn("Halcyon", out)
        self.assertEqual(pseudo.restore(out), text)


class DerivedValueTests(unittest.TestCase):
    """What a model computes from pseudonymized data must translate back to the right original."""

    def setUp(self):
        self.pseudo = pseudonymizer()

    def test_subnets_computed_inside_a_sent_range_come_back_in_order(self):
        sent = self.pseudo.pseudonymize("VPC 10.42.16.0/20").split()[-1]
        computed = [str(n) for n in ipaddress.ip_network(sent).subnets(new_prefix=22)]
        restored = self.pseudo.restore(" ".join(computed)).split()
        self.assertEqual(restored, ["10.42.16.0/22", "10.42.20.0/22", "10.42.24.0/22", "10.42.28.0/22"])

    def test_network_and_broadcast_addresses_of_a_sent_range_come_back(self):
        sent = ipaddress.ip_network(self.pseudo.pseudonymize("range 172.20.128.0/17").split()[-1])
        restored = self.pseudo.restore(f"{sent.network_address} {sent.broadcast_address} {sent[1]}").split()
        self.assertEqual(restored, ["172.20.128.0", "172.20.255.255", "172.20.128.1"])

    def test_a_summary_route_wider_than_anything_sent_comes_back_through_the_function(self):
        sent = self.pseudo.pseudonymize("10.42.16.0/22 10.42.20.0/22 10.42.24.0/22 10.42.28.0/22").split()
        nets = [ipaddress.ip_network(s) for s in sent]
        summary = nets[0]
        while not all(n.subnet_of(summary) for n in nets):
            summary = summary.supernet()
        self.assertEqual(self.pseudo.restore(str(summary)), "10.42.16.0/20")

    def test_an_address_that_was_sent_comes_back_exactly(self):
        sent = self.pseudo.pseudonymize("host 10.42.17.5 in 10.42.16.0/20").split()
        self.assertEqual(self.pseudo.restore(sent[1]), "10.42.17.5")


class ConsistencyTests(unittest.TestCase):
    """A sent host and a value the model derives must translate back into the same picture."""

    VPC = "10.42.16.0/20"
    HOSTS = ["10.42.17.5", "10.42.21.9", "10.42.25.7", "10.42.30.200"]

    def setUp(self):
        self.pseudo = pseudonymizer()
        sent = self.pseudo.pseudonymize(f"VPC {self.VPC} hosts {' '.join(self.HOSTS)}").split()
        self.sent_vpc, self.sent_hosts = ipaddress.ip_network(sent[1]), sent[3:]

    def test_each_host_comes_back_inside_the_subnet_the_model_placed_it_in(self):
        subnets = list(self.sent_vpc.subnets(new_prefix=22))
        for host in self.sent_hosts:  # what a correct model would answer, in pseudonymized space
            subnet = next(n for n in subnets if ipaddress.ip_address(host) in n)
            real_host, real_subnet = self.pseudo.restore(f"{host} {subnet}").split()
            self.assertIn(real_host, self.HOSTS)
            self.assertIn(ipaddress.ip_address(real_host), ipaddress.ip_network(real_subnet))
            self.assertTrue(ipaddress.ip_network(real_subnet).subnet_of(ipaddress.ip_network(self.VPC)))

    def test_the_address_after_a_sent_host_comes_back_as_the_address_after_it(self):
        following = str(ipaddress.ip_address(self.sent_hosts[0]) + 1)
        self.assertEqual(self.pseudo.restore(following), "10.42.17.6")

    def test_hosts_keep_their_order_inside_a_range(self):
        as_ints = [int(ipaddress.ip_address(h)) for h in self.sent_hosts]
        self.assertEqual(as_ints, sorted(as_ints))

    def test_the_location_of_the_range_is_still_hidden(self):
        self.assertNotEqual(str(self.sent_vpc), self.VPC)
        self.assertEqual(self.sent_vpc.prefixlen, 20)
        self.assertTrue(self.sent_vpc.is_private)

    def test_two_ranges_keep_their_relation_and_a_summary_of_them_comes_back(self):
        pseudo = pseudonymizer()
        a, b = pseudo.pseudonymize("10.42.16.0/22 10.42.20.0/22").split()
        summary = ipaddress.ip_network(a).supernet()
        self.assertTrue(ipaddress.ip_network(b).subnet_of(summary))
        self.assertEqual(pseudo.restore(str(summary)), "10.42.16.0/21")

    def test_a_wider_range_after_a_narrower_one_is_refused_instead_of_laid_out_wrongly(self):
        pseudo = pseudonymizer()
        pseudo.pseudonymize("subnet 10.42.24.0/22")
        with self.assertRaises(ValueError):
            pseudo.pseudonymize("vpc 10.42.16.0/20")

    def test_the_same_text_can_be_pseudonymized_twice(self):
        pseudo = pseudonymizer()
        text = "vpc 10.42.16.0/20 subnet 10.42.24.0/22 host 10.42.25.7"
        self.assertEqual(pseudo.pseudonymize(text), pseudo.pseudonymize(text))


class RangeLimitTests(unittest.TestCase):
    """Cases found by trying to break the round trip. Each one either works or says so."""

    def test_an_address_sent_before_its_range_is_refused_instead_of_getting_two_stand_ins(self):
        pseudo = pseudonymizer()
        pseudo.pseudonymize("host 10.42.17.5 is down")
        with self.assertRaises(ValueError) as caught:
            pseudo.pseudonymize("it is in vpc 10.42.16.0/20")
        self.assertIn("10.42.17.5", str(caught.exception))

    def test_an_address_and_its_range_in_the_same_text_are_consistent(self):
        pseudo = pseudonymizer()
        out = pseudo.pseudonymize("host 10.42.17.5 is in vpc 10.42.16.0/20").split()
        self.assertIn(ipaddress.ip_address(out[1]), ipaddress.ip_network(out[-1]))
        self.assertEqual(pseudo.restore(str(ipaddress.ip_network(out[-1]).broadcast_address)), "10.42.31.255")

    def test_a_network_written_with_a_dotted_netmask_is_treated_as_a_range(self):
        pseudo = pseudonymizer()
        out = pseudo.pseudonymize("ip route 10.42.16.0 255.255.240.0 via 10.42.17.1")
        tokens = out.split()
        sent = ipaddress.ip_network(f"{tokens[2]}/{tokens[3]}")  # strict: raises if it is not a network address
        self.assertEqual(tokens[3], "255.255.240.0")
        self.assertNotEqual(tokens[2], "10.42.16.0")
        self.assertIn(ipaddress.ip_address(tokens[5]), sent)
        self.assertEqual(pseudo.restore(str(sent.broadcast_address)), "10.42.31.255")
        self.assertEqual(pseudo.restore(out), "ip route 10.42.16.0 255.255.240.0 via 10.42.17.1")

    def test_a_whole_private_block_is_not_moved_and_the_caller_is_warned(self):
        pseudo = pseudonymizer()
        out = pseudo.pseudonymize("permit 192.168.0.0/16 and printer 192.168.43.10")
        self.assertIn("192.168.0.0/16", out)
        self.assertNotIn("192.168.43.10", out, "addresses inside it are still hidden")
        self.assertTrue(any("192.168.0.0/16 is a whole private block" in w for w in pseudo.warnings))
        self.assertEqual(pseudo.restore(out), "permit 192.168.0.0/16 and printer 192.168.43.10")

    def test_a_range_narrower_than_a_private_block_is_still_moved_inside_it(self):
        pseudo = pseudonymizer()
        out = pseudo.pseudonymize("permit 10.0.0.0/8 vpc 10.42.16.0/20 host 10.42.17.5").split()
        self.assertEqual(out[1], "10.0.0.0/8")
        self.assertNotEqual(out[3], "10.42.16.0/20")
        self.assertIn(ipaddress.ip_address(out[5]), ipaddress.ip_network(out[3]))

    def test_a_range_the_key_leaves_in_place_is_reported_and_stays_consistent(self):
        stuck = None
        for attempt in range(200):  # a /17 in 192.168.0.0/16 has two positions: about half the keys keep it
            key = bytes([attempt]) * 32
            pseudo = Pseudonymizer(Project(key=key))
            out = pseudo.pseudonymize("lan 192.168.0.0/17 host 192.168.3.9")
            if "192.168.0.0/17" in out:
                stuck = (pseudo, out)
                break
        self.assertIsNotNone(stuck, "expected at least one key that leaves the range in place")
        pseudo, out = stuck
        self.assertTrue(any("could not be moved" in w for w in pseudo.warnings))
        self.assertEqual(pseudo.restore("192.168.127.255"), "192.168.127.255")
        self.assertEqual(pseudo.restore(out), "lan 192.168.0.0/17 host 192.168.3.9")

    def test_values_that_are_never_changed_do_not_trip_the_guard_but_a_stuck_range_is_not_called_harmless(self):
        pseudo = pseudonymizer()
        pseudo.pseudonymize("mask 255.255.240.0 loopback 127.0.0.1 doc 192.0.2.7")
        self.assertEqual(pseudo.leaks("mask 255.255.240.0 loopback 127.0.0.1 doc 192.0.2.7"), [])
        self.assertFalse(pseudo._harmless("192.168.0.0/17"))
        self.assertTrue(pseudo._harmless("255.255.240.0"))

    def test_neighbouring_ranges_need_not_stay_neighbours(self):
        """Documented limit: only relations by shared prefix are kept, not order or adjacency."""
        moved = 0
        for attempt in range(40):
            pseudo = Pseudonymizer(Project(key=bytes([attempt + 1]) * 32))
            a, b = (ipaddress.ip_network(t) for t in pseudo.pseudonymize("10.42.16.0/20 10.42.32.0/20").split())
            self.assertFalse(a.overlaps(b))
            moved += int(int(b.network_address) - int(a.network_address) != 4096)
        self.assertGreater(moved, 0)


class ThirdReviewTests(unittest.TestCase):
    """Silent failures found by a reader who tried new ways to break the round trip."""

    def test_a_sent_host_written_with_a_wider_prefix_still_comes_back_as_itself(self):
        for attempt in range(60):
            pseudo = Pseudonymizer(Project(key=bytes([attempt + 3]) * 32))
            vpc, host = pseudo.pseudonymize("vpc 10.42.16.0/20 host 10.42.17.5").split()[1::2]
            self.assertEqual(pseudo.restore(f"{host}/18"), "10.42.17.5/18")

    def test_an_address_followed_by_a_path_is_still_replaced(self):
        for text in ("GET http://10.42.17.5/2024/report.pdf", "see http://10.42.17.5/404.html",
                     "log 10.42.17.5/2026-11-30", "bad prefix 10.42.17.5/33"):
            with self.subTest(text=text):
                pseudo = pseudonymizer()
                out = pseudo.pseudonymize(text)
                self.assertNotIn("10.42.17.5", out)
                self.assertEqual(pseudo.restore(out), text)

    def test_a_term_followed_by_a_digit_comes_back(self):
        pseudo = pseudonymizer()
        text = "bucket ztv2-prod-logs tag ZTV01 Zentrovia2024"
        out = pseudo.pseudonymize(text)
        self.assertNotIn("ztv", out.lower())
        self.assertEqual(pseudo.restore(out), text)

    def test_the_guard_knows_what_an_earlier_session_replaced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vault.json"
            first = pseudonymizer(Vault(path))
            first.pseudonymize("host 10.42.17.5 account id 482915073366")
            first.vault.save()
            second = pseudonymizer(Vault(path))
            self.assertEqual(second.leaks("check 10.42.17.5 in 482915073366"), ["10.42.17.5", "482915073366"])

    def test_the_shared_address_space_block_warns_and_a_loopback_netmask_does_not(self):
        pseudo = pseudonymizer()
        pseudo.pseudonymize("cgnat 100.64.0.0/10 host 100.64.3.7")
        self.assertTrue(any("100.64.0.0/10 is a whole private block" in w for w in pseudo.warnings))
        quiet = pseudonymizer()
        quiet.pseudonymize("lo 127.0.0.1 mask 255.255.255.0")
        self.assertEqual(quiet.warnings, [])


class DetectionEdgeTests(unittest.TestCase):
    def test_a_named_secret_is_redacted_and_its_name_is_kept(self):
        out = pseudonymizer().pseudonymize('db password=Sup3rS3cret! api_key: "abc123xyz" token')
        self.assertNotIn("Sup3rS3cret", out)
        self.assertNotIn("abc123xyz", out)
        self.assertIn("password=[REDACTED:secret]", out)

    def test_a_version_number_is_not_taken_for_an_address(self):
        text = "Upgraded agent to version 2.14.3.1 (was v1.9.0.12)"
        self.assertEqual(pseudonymizer().pseudonymize(text), text)

    def test_the_default_route_and_wildcard_masks_are_left_alone(self):
        text = "permit 0.0.0.0/0 wildcard 0.0.3.255 mask 255.255.252.0"
        self.assertEqual(pseudonymizer().pseudonymize(text), text)


class SplitKnowledgeTests(unittest.TestCase):
    """Identity is removed here; private ranges are left for a second party that does not know whose they are."""

    TEXT = ("Zentrovia: pay-api-prod-03.eu.ztv.internal 10.42.17.5 in VPC 10.42.16.0/20, NAT 52.94.76.10, "
            "account id 739104682215, owner marta.ruiz@zentrovia-logistics.com")

    def split(self) -> Pseudonymizer:
        project = Project(key=KEY, terms=list(case_module.ORG_TERMS), internal_domains=list(case_module.ORG_DOMAINS))
        return Pseudonymizer(project, ipv4="public")

    def test_identity_is_removed_and_private_ranges_are_left_as_they_are(self):
        out = self.split().pseudonymize(self.TEXT)
        for identity in ("Zentrovia", "ztv", "zentrovia-logistics.com", "739104682215", "marta.ruiz", "pay-api"):
            self.assertNotIn(identity.lower(), out.lower())
        self.assertIn("10.42.17.5", out)
        self.assertIn("10.42.16.0/20", out)

    def test_a_public_address_never_goes_to_the_second_party(self):
        self.assertNotIn("52.94.76.10", self.split().pseudonymize(self.TEXT))

    def test_what_the_second_party_receives_has_structure_but_no_identity(self):
        out = self.split().pseudonymize(self.TEXT)
        seen = exposure(["Zentrovia", "ztv", "739104682215", "52.94.76.10", "10.42.17.5", "10.42.16.0/20"], out)
        self.assertEqual(seen, {"identity": [], "structure": ["10.42.16.0/20", "10.42.17.5"]})

    def test_the_whole_chain_restores_the_original(self):
        pseudo = self.split()
        without_identity = pseudo.pseudonymize(self.TEXT)
        mapping = [{"original": "10.42.16.0/20", "placeholder": "10.200.64.0/20"},
                   {"original": "10.42.17.5", "placeholder": "10.200.65.5"}]
        for entry in mapping:  # what the second party would do
            without_identity = without_identity.replace(entry["original"], entry["placeholder"])
        self.assertNotIn("10.42.", without_identity)
        self.assertEqual(pseudo.restore(restore_from_table(without_identity, mapping)), self.TEXT)

    def test_private_and_public_values_are_classified(self):
        self.assertTrue(is_structure("10.42.16.0/20"))
        self.assertTrue(is_structure("192.168.50.4"))
        self.assertFalse(is_structure("52.94.76.10"))
        self.assertFalse(is_structure("Zentrovia"))
        self.assertFalse(is_structure("482915073366"))


class TableRestoreTests(unittest.TestCase):
    """Restoring from a mapping table returned by another party."""

    MAPPING = [{"original": "10.42.16.0/20", "placeholder": "10.200.64.0/20"},
               {"original": "10.42.17.5", "placeholder": "10.200.65.5"},
               {"original": "Halcyon", "placeholder": "Project-A"}]

    def test_values_in_the_table_come_back(self):
        self.assertEqual(restore_from_table("Project-A host 10.200.65.5 in 10.200.64.0/20", self.MAPPING),
                         "Halcyon host 10.42.17.5 in 10.42.16.0/20")

    def test_subnets_and_addresses_computed_inside_a_range_come_back_by_offset(self):
        self.assertEqual(restore_from_table("10.200.64.0/22 10.200.76.0/22 10.200.79.255 10.200.64.1", self.MAPPING),
                         "10.42.16.0/22 10.42.28.0/22 10.42.31.255 10.42.16.1")

    def test_a_value_outside_every_range_is_left_alone(self):
        self.assertEqual(restore_from_table("10.99.0.0/16 255.255.240.0", self.MAPPING), "10.99.0.0/16 255.255.240.0")

    def test_a_summary_route_comes_back_when_the_table_is_consistent_at_that_width(self):
        mapping = [{"original": f"10.42.{third}.0/22", "placeholder": f"10.200.{third + 48}.0/22"}
                   for third in (16, 20, 24, 28)]
        self.assertEqual(restore_from_table("10.200.64.0/20", mapping), "10.42.16.0/20")

    def test_a_summary_route_is_left_alone_when_the_table_scattered_the_subnets(self):
        mapping = [{"original": "10.42.16.0/22", "placeholder": "10.200.64.0/22"},
                   {"original": "10.99.20.0/22", "placeholder": "10.200.68.0/22"}]
        self.assertEqual(restore_from_table("10.200.64.0/20", mapping), "10.200.64.0/20")

    def test_a_range_whose_prefix_length_was_changed_is_not_used_for_offsets(self):
        broken = [{"original": "10.42.16.0/20", "placeholder": "10.200.64.0/24"}]
        self.assertEqual(restore_from_table("10.200.64.128/25", broken), "10.200.64.128/25")


class ExperimentTests(unittest.TestCase):
    """The experiment's own plumbing, checked without calling a model."""

    def test_every_case_accepts_its_own_expected_answer_and_rejects_an_empty_one(self):
        for case in case_module.all_cases():
            with self.subTest(case=case.name):
                self.assertTrue(case.check(case.expected))
                self.assertFalse(case.check({}))
                self.assertFalse(case.check(None))

    def test_local_pseudonymization_removes_every_canary_it_is_meant_to(self):
        known_gaps = {"Halcyon", "Coslada", "Brightwater", "Marta", "Ruiz"}  # free text, not on the deny-list
        for case in case_module.all_cases():
            with self.subTest(case=case.name):
                out = pseudonymizer().pseudonymize(task_text(case, case.prompt))
                self.assertEqual(set(found(case.canaries, out)) - known_gaps, set())

    def test_a_perfect_worker_scores_on_every_case_through_the_local_pseudonymizer(self):
        """Solve each task in pseudonymized space with code, restore, and compare with the ground truth."""
        solved = 0
        for case in case_module.all_cases():
            if case.name in ("subnet-split", "capacity", "supernet"):
                continue  # answers wider or finer than what was sent: covered by DerivedValueTests
            pseudo = pseudonymizer()
            pseudo.pseudonymize(task_text(case, case.prompt))
            answer_in_pseudo_space = pseudo.pseudonymize(__import__("json").dumps(case.expected))
            restored = first_json(pseudo.restore(answer_in_pseudo_space))
            self.assertTrue(case.check(restored), case.name)
            solved += 1
        self.assertEqual(solved, 5)

    def test_structure_check_detects_a_mapping_that_breaks_containment(self):
        good = [{"original": "10.42.16.0/20", "placeholder": "10.9.32.0/20"},
                {"original": "10.42.24.0/22", "placeholder": "10.9.40.0/22"}]
        bad = [{"original": "10.42.16.0/20", "placeholder": "10.9.32.0/20"},
               {"original": "10.42.24.0/22", "placeholder": "10.77.0.0/22"}]
        wrong_length = [{"original": "10.42.16.0/20", "placeholder": "10.9.32.0/24"},
                        {"original": "10.42.24.0/22", "placeholder": "10.9.32.0/26"}]
        self.assertTrue(structure_preserved(good))
        self.assertFalse(structure_preserved(bad))
        self.assertFalse(structure_preserved(wrong_length))
        self.assertIsNone(structure_preserved([{"original": "Zentrovia", "placeholder": "Company A"}]))

    def test_the_demo_runs_and_reports_an_exact_round_trip(self):
        import subprocess
        import sys
        result = subprocess.run([sys.executable, "-m", "pseudonymizer"], capture_output=True, text=True,
                                encoding="utf-8", stdin=subprocess.DEVNULL, timeout=60,
                                cwd=str(Path(__file__).resolve().parent.parent))
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = result.stdout.split("--- what would be sent")[1].split("--- a model splits")[0]
        for original in ("Zentrovia", "ztv", "10.42.", "52.94.76.10", "482915073366", "marta", "AKIA"):
            self.assertNotIn(original.lower(), sent.lower())
        self.assertIn("10.42.16.0/21, 10.42.24.0/21", result.stdout)
        self.assertIn("round trip exact", result.stdout)

    def test_the_demo_pseudonymizes_text_from_standard_input(self):
        import subprocess
        import sys
        result = subprocess.run([sys.executable, "-m", "pseudonymizer", "--term", "Acme", "--domain", "acme.corp", "-"],
                                input="Acme db at 10.1.2.3 in 10.1.0.0/16, api.acme.corp", capture_output=True,
                                text=True, encoding="utf-8", timeout=60, cwd=str(Path(__file__).resolve().parent.parent))
        self.assertEqual(result.returncode, 0, result.stderr)
        sent = result.stdout.split("--- what would be sent")[1].split("--- a model splits")[0]
        self.assertNotIn("acme", sent.lower())
        self.assertNotIn("10.1.", sent)
        self.assertIn("api.corp1.example", sent)

    def test_first_json_finds_the_object_inside_prose(self):
        self.assertEqual(first_json('Here you go:\n```json\n{"a": [1, 2]}\n```\nDone.'), {"a": [1, 2]})
        self.assertIsNone(first_json("no json here"))


if __name__ == "__main__":
    unittest.main()
