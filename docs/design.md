# Design

## The problem

An engineer wants a cloud model to work on real infrastructure data: split a
range into subnets, review a firewall rule set, read a bucket policy, triage
an incident note. The data says whose infrastructure it is and how it is laid
out. The goal is to hand the model something it can still reason about,
without handing over either of those.

Two different things are worth hiding, and they behave differently:

| | Examples | Identifies the owner on its own? | Needed to solve the task? |
|---|---|---|---|
| **Identity** | Organisation, product and project names, domains, host names, e-mail addresses, people, customers, cloud account ids, public IP addresses | Yes | Only as labels: the model needs to know two mentions are the same thing, not what the thing is called |
| **Structure** | Private IP addresses and ranges, which range contains which, sizes | No, not by itself | Yes, exactly: the arithmetic is the task |

That asymmetry drives the design. Identity can be replaced by opaque labels.
Structure has to be replaced by *other structure with the same shape*.

## Who can know what: the five arrangements tested

Three parties: **this machine**, a **second model** that helps to pseudonymize
(Gemini in the experiment) and the **worker** that does the task (Claude).

| Arm | This machine does | Second model receives | Worker receives | The mapping lives |
|---|---|---|---|---|
| `raw` | nothing | - | the real data | nowhere |
| `local` | replaces identity and structure with code | - | pseudonymized data | on this machine |
| `cloud` | nothing | the real data, to rewrite all of it | pseudonymized data | in the second model's reply |
| `split` | replaces identity (and public addresses) with code | real private ranges, with no indication of whose they are, to transform them, plus any name the code missed | pseudonymized data | identity on this machine; structure in the second model's reply |
| `hybrid` | replaces identity and structure with code | the already pseudonymized text, to point out names the code missed | pseudonymized data | on this machine |

`split` is the split-knowledge arrangement: no single outside party holds
both whose network it is and what the network looks like. The second model
sees real ranges without an owner; the worker sees neither.

## The local mechanisms

### A keyed function for addresses

`pseudonymizer/ipmap.py` maps IPv4 addresses with a keyed, prefix-preserving
permutation. It walks the address bit by bit; each bit is flipped or kept
according to a pseudo-random function (HMAC-SHA256 under the project key) of
the bits before it. This is the construction introduced by Crypto-PAn; see
[state of the art](state-of-the-art.md#21-prefix-preserving-ip-anonymization).

What follows from the construction, and is checked by the tests on thousands
of random addresses:

- Two addresses sharing their first *k* bits map to two addresses sharing
  their first *k* bits, and no more. Prefix lengths, containment and overlap
  between ranges are therefore preserved exactly.
- It is a bijection, and the inverse is computed from the key. There is no
  table of addresses to keep.

Four adjustments make the output usable as network data:

| Adjustment | Why | Cost |
|---|---|---|
| Private blocks are permuted inside themselves (10/8, 172.16/12, 192.168/16, 100.64/10) | A private address must stay private, or the model's reasoning about routing and NAT changes | The block an address belongs to is visible |
| Loopback, link-local, multicast, documentation ranges and every netmask value are untouched | Their value *is* their meaning, and they identify nobody | None |
| The bits that lead towards a special block are never flipped | Guarantees no public address lands in a private or reserved block, and keeps the mapping a bijection | A public address keeps the leading bits it shares with the nearest special block. In the worst case (addresses in a /8 that contains a special block, such as 172.x or 192.x) the first octet is visible |
| The last octet is kept | `.1` and `.254` conventions survive; a bare address and the same address with its prefix length map consistently | Host numbering inside a /24 is visible |

### Translating the answer back

The model's answer contains three kinds of address:

1. **One that was sent.** Looked up: exact.
2. **One computed inside a range that was sent**: a subnet of it, its
   broadcast address, its first host. It is moved by its offset into the
   original range. Arithmetic and order are preserved, which the bit-wise
   inverse alone would not do for host parts.
3. **Anything else**, for example a summary route wider than any range that
   was sent. It goes through the inverse of the keyed function. This is the
   case a table cannot handle: the value was never in it.

### A vault for names

Names have no structure worth preserving beyond "same or different" and a
valid format, so they get table-backed pseudonyms: `company1`,
`corp1.example`, `user-bmwt`, a 12-digit number for an account id. Host names
are handled label by label: role and environment words (`api`, `prod`, `eu`)
and digits are kept, the rest is replaced, so `pay-api-prod-03.eu.ztv.internal`
becomes `xzjht-api-prod-03.eu.corp2.example`. Pseudonyms are derived from the
key, so the same project produces the same pseudonyms on every run.

Secrets (access keys, tokens, private keys) are redacted and never restored.

### Failing closed

`Pseudonymizer.guard()` refuses to release text that still contains any value
it has replaced before, or any configured term. It only knows what it knows:
a name nobody listed and no detector found passes through. That gap is what
the `hybrid` and `split` arms use the second model for.

## Where the secret is

| Thing | Where it lives | Leaves the machine? |
|---|---|---|
| Project key | Memory in the experiment; a local file in real use | Never |
| Vault (names) | A local JSON file, excluded from Git | Never |
| List of known terms and domains | Local configuration | Never: it is an inventory of what is confidential |
| Address mapping | Not stored for the function; the sent tokens are remembered locally for exact lookups | Never |

One key and one vault per project. A key shared across clients would let
whoever sees the pseudonyms link them.

In the `cloud` and `split` arms part of the mapping exists in the second
model's reply, which means at its provider. For `split` that part is "private
range A became private range B", with no owner attached.

## What this does not protect against

Stated here because a pseudonymizer invites over-trust. Sources are in the
[state of the art](state-of-the-art.md#e-what-no-technique-solves).

- **The shape itself is a fingerprint.** The number and sizes of the subnets,
  and how they nest, survive by design. For a network with a public footprint
  that can be enough to recognise it.
- **Context identifies.** Sector, country, size, the description of an
  incident: none of these is an identifier and all of them narrow the field.
- **The question reveals intent**, whatever the placeholders say.
- **What nobody detected leaves in clear.** Recall is never 1.
- **The provider knows its customer** through the account, the billing and
  the connection. Pseudonymizing the content protects the content: logs,
  retention, human review, a breach. It does not make the sender anonymous.
- **This is pseudonymization, not anonymization.** It is reversible by
  whoever holds the key and the vault, and where people are involved the
  result is still personal data under the GDPR.
- **Prefix-preserving mappings have a known weakness**: learning one real
  address and its pseudonym reveals the leading bits of every address that
  shares a prefix with it.

## Scope of the proof of concept

- IPv4 only. IPv6 is not handled.
- Detection is by pattern and by list. There is no parser for device
  configurations, Terraform or YAML: the text is treated as text.
- AWS account ids and ARNs are covered; Azure and GCP identifiers are not.
- Non-CIDR ranges (`10.0.0.5-10.0.0.20`) are mapped address by address and
  stop being contiguous.
- Restoration assumes every address in the answer came from the pseudonymized
  space. An address the model brings from its own knowledge (a public DNS
  resolver, say) would be translated as well, wrongly.
