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
- It is a bijection, and the inverse is computed from the key. No table of
  individual addresses is needed to reverse it; the only thing remembered is
  which ranges were sent (see below).

Four adjustments make the output usable as network data:

| Adjustment | Why | Cost |
|---|---|---|
| Private blocks are permuted inside themselves (10/8, 172.16/12, 192.168/16, 100.64/10) | A private address must stay private, or the model's reasoning about routing and NAT changes | The block an address belongs to is visible |
| Loopback, link-local, multicast, documentation ranges and every netmask value are untouched | Their value *is* their meaning, and they identify nobody | None |
| The bits that lead towards a special block are never flipped | Guarantees no public address lands in a private or reserved block, and keeps the mapping a bijection | A public address keeps the leading bits it shares with the nearest special block. In the worst case (addresses in a /8 that contains a special block, such as 172.x or 192.x) the first octet is visible |
| The last octet is kept | `.1` and `.254` conventions survive; a bare address and the same address with its prefix length map consistently | Host numbering inside a /24 is visible |

### Ranges move as a whole

The function above is applied to **where a range is**, not to what is inside
it. Every range that appears in the text becomes a block: the block is
relocated by the keyed function, and an address inside it keeps its offset
from the start of the block. `10.42.16.0/20` may become `10.248.176.0/20`,
and then `10.42.17.5` becomes `10.248.177.5`.

This is a trade, and the first version of this code made the other choice.

| | Shuffle inside the range too | Keep offsets inside the range (current) |
|---|---|---|
| Location of the range | hidden | hidden |
| Relations between ranges | preserved | preserved |
| Layout inside the range (which subnet is first, which host is `.5`) | hidden | **visible** |
| The second /22 the model computes | comes back as some /22 of the original range, not necessarily the second | comes back as the second |
| "Host X is in subnet Y", where X was sent and Y was computed | **can come back false** | comes back true |
| Broadcast address, next address, a range of hosts | wrong or scattered | exact |

The left column is what a prefix-preserving permutation gives on its own. It
passed the first seven tasks of the experiment, because none of them related a
host that was sent to a subnet the model derived. An independent read of the
repository found the inconsistency; the eighth task (`host-placement`) and
`ConsistencyTests` exist because of it.

Limits of the block rule, all found by trying to break it:

- **Ranges first.** All the ranges of one conversation have to be known
  before the first is sent, or at least the widest first, and before any
  address inside them. If a /22, or a single host, has been sent and the /20
  around it arrives later, the code refuses instead of laying it out wrongly.
- **No range, no exact arithmetic.** An address that is in no range that was
  sent goes through the function bit by bit, keeping only its last octet. The
  subnet a model derives around it comes back right; its broadcast address
  or its neighbour does not. A network written as an address plus a dotted
  netmask counts as a range.
- **Whole private blocks do not move.** `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16` and `100.64.0.0/10` map to themselves by construction. If
  one were made a block, every address inside it would keep its real value,
  so it is not: addresses inside are still shuffled, and what a model
  computes relative to the whole block does not translate back
  consistently. There is no way to have both; the code warns.
- **Small spaces.** A range can only move inside its private block. A /16 in
  `172.16.0.0/12` has 16 possible positions and a /17 in `192.168.0.0/16`
  has two, so about half the keys leave that /17 in place. The code warns
  when a range did not move, and still treats it as a block so that the
  round trip stays consistent.
- **Order and adjacency between separate ranges are not preserved.** Only
  relations by shared prefix are. Two neighbouring /20s need not be
  neighbours afterwards.

### Translating the answer back

An address or range in the answer is handled by where it falls:

1. **Inside a block that was sent**, whether it was sent itself or computed
   by the model: moved back by its offset. A subnet, the broadcast address,
   the next host, the host that was in the prompt: all the same rule, so they
   agree with each other.
2. **Wider than any block** (a summary route), or in no block at all: through
   the inverse of the keyed function. This is the case a lookup table cannot
   handle, because the value was never in it.

### A vault for names

Names have no structure worth preserving beyond "same or different" and a
valid format, so they get table-backed pseudonyms: `company1`,
`corp1.example`, `user-bmwt`, a 12-digit number for an account id. Host names
are handled label by label: role and environment words (`api`, `prod`, `eu`)
and digits are kept, the rest is replaced, so `pay-api-prod-03.eu.ztv.internal`
becomes `xzjht-api-prod-03.eu.corp2.example`. Generated parts (`xzjht`,
`user-bmwt`, account numbers) are derived from the key. Numbered ones
(`company1`, `corp1`) follow the order of first appearance, so pseudonyms are
stable across runs only if the vault is kept.

Secrets (access keys, tokens, private keys) are redacted and never restored.

### Failing closed

`Pseudonymizer.guard()` refuses to release text that still contains any value
it has replaced before (in this session, or recorded in the vault by an
earlier one for addresses, account ids, domains and terms), or any configured term. It compares whole values, not their
parts: a short host name or a user name written on its own is not caught. It only knows what it knows:
a name nobody listed and no detector found passes through. That gap is what
the `hybrid` and `split` arms use the second model for.

## Where the secret is

| Thing | Where it lives | Leaves the machine? |
|---|---|---|
| Project key | Memory in the experiment; a local file in real use | Never |
| Vault (names) | A local JSON file, excluded from Git | Never |
| List of known terms and domains | Local configuration | Never: it is an inventory of what is confidential |
| Address mapping | The function is not stored. The blocks that were sent (original range and placeholder range) are kept in the vault | Never |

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
- Every dotted quad is treated as an address, well-known public resolvers such
  as `8.8.8.8` included. Version numbers are skipped only when they follow
  `v` or the word "version".
- **Not detected at all**: IPv6 and MAC addresses, phone numbers, e-mail
  addresses outside the listed domains, people and any name not on the list
  of terms. Secrets are detected by five patterns only: AWS access keys,
  GitHub tokens, PEM private keys, bearer tokens, and assignments whose name
  says the value is a secret (`password=`, `api_key:`). Anything else that is
  secret goes out in clear.
