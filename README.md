# infra-pseudonymizer-poc

[![ci](https://github.com/marcherramos/infra-pseudonymizer-poc/actions/workflows/ci.yml/badge.svg)](https://github.com/marcherramos/infra-pseudonymizer-poc/actions/workflows/ci.yml)

For engineers who want a cloud model to work on infrastructure data without
handing over whose infrastructure it is. Real values are swapped for stand-ins
that keep the technical properties a model needs: a subnet stays a subnet of
the same size inside the same parent, a private address stays private, an
account id stays twelve digits. The model does the work on the stand-ins and
the answer is translated back, including values the model computed and was
never sent.

Why it matters: what you paste into a cloud model can end up in someone else's
logs, and an address plan with the names of your systems on it is a map for
whoever reads them. The stand-ins are also called placeholders or pseudonyms
in the code and the documents.

Status: proof of concept. The code is tested and a small experiment was run
with two real models. It is not a product and nobody has tried to break it
([what was measured](#what-was-measured)).

## What changes

When you paste a firewall rule set or an incident note into a cloud model, you
have two bad options today: send it as it is, or blank out the sensitive parts
and get an answer about `[REDACTED]`. Redaction tools built for personal data
typically do the second: an address becomes a token, and the model can no
longer tell you whether `10.42.16.0/20` overlaps `10.42.24.0/22`.

| Today | With this |
|---|---|
| Send the real ranges, names and account ids | Send stand-ins; the originals and the key stay on your machine |
| Or redact, and the model cannot do network arithmetic | Stand-ins keep sizes, nesting and overlap, so subnetting and rule evaluation still work |
| A table of replacements translates back only what was in it | Ranges are relocated by a function that can be reversed, so a subnet or a wider summary block the model computed translates back too |
| One outside party sees everything | Five arrangements were measured for who sees what, including one where the party that sees the real ranges is not given the names the local list knows (it still saw the five the list missed) |

## What "pseudonymizer" means

A **pseudonym** is a stand-in for a real value. To pseudonymize is to replace
real values with stand-ins and keep, separately, the means to put the
originals back. Three related words are often used as if they were the same:

| | What it does | Can the original come back? | Can the model still compute on it? |
|---|---|---|---|
| **Redaction / masking** | Blanks the value out: `[REDACTED]`, `x.x.x.x` | No | No |
| **Anonymization** | Changes the data so that nobody, the owner included, can link it back | No, by definition | Sometimes |
| **Pseudonymization** | Swaps the value for a stand-in; the key to reverse it is kept apart | Yes, by whoever holds the key | Yes, if the stand-in keeps the right properties |

This project does the third, and the name says so on purpose. Calling it an
anonymizer would promise something it does not do: the mapping is reversible,
and the shape of the network survives.

Why it is the right tool for this job:

- **The answer has to come back in real terms.** A subnet plan about
  `10.248.176.0/20` is useless until it reads `10.42.16.0/20` again. Only a
  reversible replacement allows that.
- **The model needs something it can compute on.** A blanked-out address
  cannot be split, compared or matched against a rule. A stand-in with the
  same size and the same nesting can.
- **What makes it safe is where the secret is.** With the local code alone,
  the originals, the key and the table of names never leave your machine.
  What leaves is the stand-ins, and whoever sees them, in a provider's logs
  or after a breach, cannot reverse them without the key, beyond guessing
  among the few positions a small private range can take (see
  [Scope](#scope)). (The arrangements
  that bring in a second model do send it part of the real data; that is
  what the experiment measures.)
- **It is a recognised safeguard, not an invention.** The GDPR, which deals
  with personal data, names pseudonymisation as a protective measure and
  defines it the same way:
  data that "can no longer be attributed" to its subject "without the use of
  additional information", provided that information "is kept separately"
  (Art. 4(5)). Most infrastructure data is not personal data, but the
  idea carries over unchanged. Where the text names people (e-mail
  addresses, user names), the pseudonymized text is still personal data
  under the GDPR for whoever holds the key, and sending it to a provider is
  still processing.

What "safe" does not mean here is listed under
[What this does not protect against](#what-this-does-not-protect-against):
it reduces what an outside party learns from the content, it does not make
the sender anonymous, and it is only as complete as the detection.

## See it

Nothing is sent anywhere by this command. Python 3.11+, no packages.

```bash
git clone https://github.com/marcherramos/infra-pseudonymizer-poc
cd infra-pseudonymizer-poc
python -m pseudonymizer
```

It prints a sample before and after. The stand-ins change on every run,
because the demo uses a random key.

```text
--- original (stays on this machine)
Zentrovia incident: pay-api-prod-03.eu.ztv.internal (10.42.17.5/24) cannot reach db01.ztv.internal at 10.42.32.10.
VPC 10.42.16.0/20, peered with 172.20.0.0/16. NAT gateway 52.94.76.10. Netmask 255.255.240.0.
Bucket arn:aws:s3:::ztv-prod-billing-exports, role arn:aws:iam::482915073366:role/ZTV-Deploy.
Contact marta.ruiz@zentrovia-logistics.com. Access key AKIAIOSFODNN7EXAMPLE.

--- what would be sent
Company1 incident: xwzdg-api-prod-03.eu.corp2.example (10.248.177.5/24) cannot reach db01.corp2.example at 10.248.158.10.
VPC 10.248.176.0/20, peered with 172.27.0.0/16. NAT gateway 47.164.110.10. Netmask 255.255.240.0.
Bucket arn:aws:s3:::company2-prod-billing-exports, role arn:aws:iam::712477490926:role/COMPANY2-Deploy.
Contact user-fgmt@corp1.example. Access key [REDACTED:aws-access-key].

--- a model splits 10.248.176.0/20 in two and answers
    10.248.176.0/21, 10.248.184.0/21
--- translated back, although those two ranges were never sent
    10.42.16.0/21, 10.42.24.0/21
```

What to look for:

- The host `10.248.177.5` is still inside the VPC `10.248.176.0/20`, as
  `10.42.17.5` was inside `10.42.16.0/20`. The database is still outside the
  VPC, in the same /16.
- The two halves the model computed were never sent, and they come back as
  the two halves of the real VPC, in the same order.
- Private addresses stayed private and the public NAT address stayed public.
  The netmask is a value, not a location, so it is left as it is.
- The database address has no range around it in this text. It is still
  hidden and still in the right /16, but only arithmetic inside a range that
  was sent translates back exactly (see [Scope](#scope)).
- `api-prod-03.eu` and `db01` survived, because they say what the machine does
  and not whose it is. The part that named the product did not.
- The access key is gone and will not come back.

Everything here is fictional: the organisation, its network and its people.

To try it on your own text:

```bash
python -m pseudonymizer --term Acme --domain acme.corp notes.txt
```

## What was measured

Eight small tasks: subnetting, overlaps, firewall rules, capacity, summary
routes, placing hosts in derived subnets, an S3 bucket policy and a free-text
incident note. Each has a right answer computed by code. Each task went to
the **worker**, the model that does the task (Claude), in five arrangements,
three times each. A **second model** (Gemini) helped in three of them.

Two kinds of real value were tracked:

- **Identity**: what says whose data it is. Names, domains, account ids,
  people, public addresses. 16 of them across the tasks.
- **Real ranges**: private addresses and ranges. They say how the network is
  laid out, not whose it is. 37 of them.

In the table, the first column is "higher is better". The other four count
real values that reached each model, so **lower is better**.

| Arrangement | Correct answers | Worker saw: identity | Worker saw: real ranges | Second model saw: identity | Second model saw: real ranges |
|---|---|---|---|---|---|
| Real data, no protection | 24/24 | 16 | 37 | - | - |
| `local`: code on this machine only | 24/24 | 5 | 0 | - | - |
| `cloud`: the second model rewrites everything | 24/24 | 0 | 0 | 16 | 37 |
| `split`: code removes the owner, the second model transforms the ranges | 24/24 | 0 | 0 | 5 | 37 |
| `hybrid`: code transforms everything, the second model points out names the code missed | 24/24 | 0 | 0 | 5 | 0 |

Every arrangement scored 24 of 24, so these tasks do not separate them on
usefulness. Read the exposure columns:

- **Code alone misses what it was not told about.** The 5 identity values are
  free-text names (a project, a site, a customer, a person) deliberately left
  off the list of known terms.
- **Letting a second model rewrite everything moves the disclosure, it does
  not remove it.** That model saw all of it.
- **Split knowledge** (no single outside party is meant to hold both the
  owner and the layout) **works at this scale, with a caveat.** The second model
  kept the structure of the ranges in every case that has more than one
  range (same sizes, same nesting; four of the eight tasks)
  without being given the names the code knew, and the worker saw neither the
  owner nor the layout. But the second model also saw the 5 names the local
  list missed, next to the real ranges. The split is as good as that list.
- **`hybrid` shows the second model no real range.** It still hands it the
  same 5 names, which with `local` would have gone to the worker instead. A
  model running locally in that reviewing role would avoid it, and was not
  tested.

What the table does not say: eight easy tasks written by the author, one call
to the second model per case, nobody trying to re-identify anything. A perfect
score also hid a real defect for one whole run. That story, the run files
and the limits of the experiment are in
[docs/results.md](docs/results.md).

## How it works, in short

- **A range moves as a whole.** Where it sits is changed by a keyed function
  that keeps the relations between ranges: two ranges that shared their first
  *k* bits still share exactly *k* bits. It is the Crypto-PAn construction
  (2002), a prefix-preserving permutation, with adjustments so that
  private stays private, public stays public, and special values (loopback,
  netmasks, documentation ranges) are left alone.
- **Inside a range, addresses keep their offset.** That is what makes the
  model's arithmetic translate back exactly: the second /22, the broadcast
  address, the next host. The price is that the layout *inside* a range is
  visible; its location is not.
- **Names** (organisation, domains, host labels, users, account ids) get
  stable stand-ins from a local table, the "vault". Role and environment
  words in host names are kept.
- **Secrets** that match five patterns are redacted and never restored.
- **A guard** refuses to release text that still contains a value it has
  already replaced or was told to hide. It compares whole values: a full
  host name, a full e-mail address, an address, an account id, a term.
- **Translating back**: inside a range that was sent, by offset; a block wider
  than anything sent, through the inverse of the function.

The key and the vault never leave the machine. See [docs/design.md](docs/design.md).

## What is new here, and what is not

Not new: prefix-preserving anonymization of network data is twenty years old,
and tools such as `netconan` apply it to device configurations, and can undo
it for addresses. Pseudonymizing prompts for a language model is common for
personal data.

What a search of the literature and of existing tools did not find, and this
proof of concept puts together: pseudonymization for a model, that preserves
network structure, with translation back of values the model derives. Nor did
it find a published design that splits knowledge between two cloud models.
"Not found" is not "does not exist". The sources, and what could not be
confirmed, are in [docs/state-of-the-art.md](docs/state-of-the-art.md).

## What this does not protect against

- **The shape of a network is a fingerprint.** How many subnets, of which
  sizes, nested how: all of that survives by design, and so does the layout
  inside each range.
- **One known pair unravels neighbours.** Whoever learns one real address and
  its stand-in learns where that whole range went.
- **A public address keeps part of itself.** Its last octet, and the leading
  bits it shares with the nearest reserved block: a `52.x` address stays
  somewhere in `32.x` to `63.x`.
- **Context identifies.** Sector, country, size, the story of an incident.
- **The question itself reveals intent.**
- **What nobody detected leaves in clear.** The guard only knows what it has
  replaced or was told about.
- **The provider knows who its customer is**, whatever the content says, and
  two providers could compare notes.
- It is pseudonymization, not anonymization: reversible by whoever holds the
  key and the vault.

## Scope

- IPv4 only. Text is treated as text: there is no parser for device
  configurations, Terraform or YAML.
- **Not detected**: IPv6 and MAC addresses, phone numbers, e-mail addresses
  outside the listed domains, people, Azure and GCP identifiers, any name
  not given with `--term`, addresses written with hyphens
  (`ip-10-42-17-5.internal`) or glued to a `v`, and an account id that is
  neither inside an ARN nor labelled as one.
- **Parts of a value are not tracked.** If `pay-api-prod-03.eu.ztv.internal`
  is replaced and the short name `pay-api-prod-03` appears on its own
  elsewhere, the short name goes out and the guard does not notice. The same
  holds for a user name written without its e-mail domain.
- **Letter case is not always restored exactly**: host names and e-mail
  addresses can come back in lower case, and a term comes back as it was
  configured.
- **Secrets** are found by five patterns: AWS access keys, GitHub tokens, PEM
  private keys, bearer tokens, and assignments whose name says the value is a
  secret (`password=`, `api_key:`). Any other secret goes out in clear.
- Every dotted quad is treated as an address, well-known resolvers such as
  `8.8.8.8` included, and an address the model brings from its own knowledge
  is translated "back" as well, wrongly.
- **Exact arithmetic needs a range.** A range is a CIDR block, or an address
  followed by a dotted netmask. An address with no range around it in the
  text is still hidden and keeps its relations by shared prefix, but its
  broadcast address, first host or neighbours do not translate back.
- **A summary block translates back; addresses computed relative to it do
  not.** Its first address, its broadcast address or its usable range are
  translated by whichever sent range they fall in, or bit by bit, and can
  come back wrong.
- **Order and adjacency between separate ranges are not kept.** Two
  neighbouring /20s need not be neighbours after the swap; "the next free
  block" is not a question to ask.
- **A whole private block cannot move.** `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16` and `100.64.0.0/10` are sent as they are. Addresses inside
  them are still replaced, but what a model computes relative to the whole
  block does not translate back consistently. The code warns when this
  happens.
- **A private range has few places to go.** It can only move inside its own
  private block: a /16 in `172.16.0.0/12` has 16 positions, a /17 in
  `192.168.0.0/16` has two, and about half the keys leave that /17 where it
  is. The code warns when a range did not move. With several ranges in a
  small block, one range's stand-in can be another's real value; the guard
  then refuses the text.
- All ranges of a conversation have to be sent widest first, and before any
  address inside them, or all together. The code refuses otherwise.
- Ranges that are not CIDR blocks (`10.0.0.5-10.0.0.20`) are handled address
  by address.

More in [docs/design.md](docs/design.md#scope-of-the-proof-of-concept).

## Check it yourself

```bash
python -m unittest discover -s tests -v     # 67 tests, a few seconds, no model, no network
```

They include: prefix preservation and reversibility on 5,000 random addresses,
containment and overlap between ranges, private and public staying what they
were, exact round trips of text, hosts and derived subnets translating back
consistently, summary routes, the limits listed under Scope (each one either
works or is refused or warned about), the split arrangement end to end, and
the right answers the experiment compares against. The experiment itself needs two model clients;
see [docs/results.md](docs/results.md#reproducing).

## Repository

```text
pseudonymizer/   ipmap.py (the keyed function), core.py (ranges, names, vault, guard, restore),
                 table.py (restoring from a table returned by another party), __main__.py (the demo)
experiment/      cases.py (tasks and ground truth), run.py (the five arrangements), report.py, models.py
tests/           unit tests; no model is called
results/         the run files, as written
docs/            design, results, state of the art
```

## Author

Miguel Ángel Arquero · [GitHub](https://github.com/marcherramos) ·
[LinkedIn](https://www.linkedin.com/in/miguel-angel-arquero-ramos-156a1250/)

## License

[MIT](LICENSE)
