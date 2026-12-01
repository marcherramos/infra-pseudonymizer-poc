# infra-pseudonymizer-poc

[![ci](https://github.com/marcherramos/infra-pseudonymizer-poc/actions/workflows/ci.yml/badge.svg)](https://github.com/marcherramos/infra-pseudonymizer-poc/actions/workflows/ci.yml)

For engineers who want a cloud model to work on infrastructure data without
handing over whose infrastructure it is. Real values are swapped for stand-ins
that keep the technical properties a model needs: a subnet stays a subnet of
the same size inside the same parent, a private address stays private, an
account id stays twelve digits. The model does the work on the stand-ins and
the answer is translated back, including values the model computed and was
never sent.

Status: proof of concept. The code is tested and a small experiment was run
with two real models; it is not a product and nobody has tried to break it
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
| Or redact, and the model cannot do network arithmetic | Stand-ins keep prefix lengths, containment and overlap, so subnetting and rule evaluation still work |
| A lookup table translates back only what was in it | Addresses are mapped by a keyed function with an inverse, so a subnet or a summary route the model computed translates back too |
| One party sees everything | Three arrangements were tested for who sees what, including one where no outside party holds both the owner and the layout |

## See it

Nothing is sent anywhere by this command. Python 3.11+, no packages.

```bash
git clone https://github.com/marcherramos/infra-pseudonymizer-poc
cd infra-pseudonymizer-poc
python -m pseudonymizer
```

It prints a sample before and after (the stand-ins change on every run,
because the demo uses a random key):

```text
--- original (stays on this machine)
Zentrovia incident: pay-api-prod-03.eu.ztv.internal (10.42.17.5/24) cannot reach db01.ztv.internal at 10.42.32.10.
VPC 10.42.16.0/20, peered with 172.20.0.0/16. NAT gateway 52.94.76.10. Netmask 255.255.240.0.
Bucket arn:aws:s3:::ztv-prod-billing-exports, role arn:aws:iam::482915073366:role/ZTV-Deploy.
Contact marta.ruiz@zentrovia-logistics.com. Access key AKIAIOSFODNN7EXAMPLE.

--- what would be sent
Company1 incident: xkdgd-api-prod-03.eu.corp2.example (10.211.48.5/24) cannot reach db01.corp2.example at 10.211.6.10.
VPC 10.211.48.0/20, peered with 172.24.0.0/16. NAT gateway 38.48.36.10. Netmask 255.255.240.0.
Bucket arn:aws:s3:::company2-prod-billing-exports, role arn:aws:iam::185094831629:role/COMPANY2-Deploy.
Contact user-ddgt@corp1.example. Access key [REDACTED:aws-access-key].
```

What to look for:

- The host `10.211.48.5` is still inside the VPC `10.211.48.0/20`, as
  `10.42.17.5` was inside `10.42.16.0/20`. The database is still in a
  different /24 of the same /16.
- Private addresses stayed private, the public NAT address stayed public, and
  the netmask was not touched.
- `api-prod-03.eu` and `db01` survived, because they say what the machine does
  and not whose it is. The part that named the product did not.
- The access key is gone and will not come back.

Everything here is fictional: the organisation, its network and its people.

To try it on your own text:

```bash
python -m pseudonymizer --term Acme --domain acme.corp < notes.txt
```

## What was measured

Seven small tasks (subnetting, overlaps, firewall rules, capacity, summary
routes, an S3 bucket policy, a free-text incident note), each with a right
answer computed by code. Each task went to the worker (Claude) five ways, three
times each. A second model (Gemini) helped in three of them.

| Arrangement | Correct answers | Worker saw identity | Worker saw real ranges | Second model saw identity | Second model saw real ranges |
|---|---|---|---|---|---|
| Real data, no protection | 21/21 | 16/16 | 31/31 | - | - |
| Code on this machine only | 21/21 | 5/16 | 0/31 | - | - |
| The second model rewrites everything | 21/21 | 0/16 | 0/31 | 16/16 | 31/31 |
| **Split knowledge**: code removes the owner, the second model transforms the ranges | 21/21 | 0/16 | 0/31 | 5/16 | 31/31 |
| **Review**: code transforms everything, the second model only points out names the code missed | 21/21 | 0/16 | 0/31 | 5/16 | 0/31 |

"Identity" is what says whose data it is: names, domains, account ids, people,
public addresses. "Real ranges" are private addresses and ranges, which say how
the network is laid out but not whose it is.

What the table says:

- **Usefulness was not lost.** Every arrangement got the same answers as the
  real data.
- **Code alone misses what it was not told about.** The 5 identity values that
  got through are free-text names (a project, a site, a customer, a person)
  that were deliberately left off the list of known terms.
- **Letting a second model rewrite everything moves the disclosure, it does
  not remove it.** That model saw all of it.
- **Split knowledge works at this scale.** The second model transformed the
  ranges correctly every time (same prefix lengths, same nesting) without
  being told whose they were, and the worker saw neither the owner nor the
  layout. The second model still saw the 5 names the local list missed, next
  to the real ranges.
- **Review exposes the least.** The second model never saw a real range.

What the table does not say: seven easy tasks written by the author, one call
to the second model per case, nobody trying to re-identify anything. Full
tables, a first run with three wrong answers and what was changed after it,
and the limits of the experiment are in [docs/results.md](docs/results.md).

## How it works, in short

- **Addresses** go through a keyed, prefix-preserving permutation: two
  addresses that share their first *k* bits before still share exactly *k*
  bits after. It is a function with an inverse, not a table. The construction
  is the one of Crypto-PAn (2002), with adjustments so that private stays
  private, public stays public, and special values (loopback, netmasks,
  documentation ranges) are left alone.
- **Names** (organisation, domains, host labels, users, account ids) get
  stable pseudonyms from a local vault. Role and environment words in host
  names are kept.
- **Secrets** are redacted and never restored.
- **A guard** refuses to release text that still contains a value it knows is
  original.
- **Translating back**: what was sent is looked up; what the model computed
  inside a range that was sent is moved by its offset; anything else goes
  through the inverse of the function.

The key and the vault never leave the machine. See [docs/design.md](docs/design.md).

## What is new here, and what is not

Not new: prefix-preserving anonymization of network data is twenty years old,
and tools such as `netconan` apply it to device configurations. Pseudonymizing
prompts for a language model is common for personal data.

What a search of the literature and of existing tools did not find, and this
proof of concept puts together: pseudonymization for a model, that preserves
network structure, with translation back of values the model derives. Nor did
it find a published design that splits knowledge between two cloud models.
"Not found" is not "does not exist"; the sources, and what could not be
confirmed, are in [docs/state-of-the-art.md](docs/state-of-the-art.md).

## What this does not protect against

- **The shape of a network is a fingerprint.** How many subnets, of which
  sizes, nested how: all of that survives by design.
- **Context identifies.** Sector, country, size, the story of an incident.
- **The question itself reveals intent.**
- **What nobody detected leaves in clear.** A guard only knows what it knows.
- **The provider knows who its customer is**, whatever the content says.
- It is pseudonymization, not anonymization: reversible by whoever holds the
  key and the vault.

## Scope

IPv4 only. Text is treated as text: there is no parser for device
configurations, Terraform or YAML. AWS account ids and ARNs are covered; Azure
and GCP identifiers are not. Ranges that are not CIDR blocks stop being
contiguous. More in [docs/design.md](docs/design.md#scope-of-the-proof-of-concept).

## Check it yourself

```bash
python -m unittest discover -s tests -v     # 43 tests, a few seconds, no model, no network
```

They include: prefix preservation and reversibility on 5,000 random addresses,
containment and overlap between ranges, private and public staying what they
were, exact round trips of text, restoring of derived subnets, broadcast
addresses and summary routes, the split arrangement end to end, and the
experiment's own ground truth. The experiment itself needs two model clients;
see [docs/results.md](docs/results.md#reproducing).

## Repository

```text
pseudonymizer/   ipmap.py (the address function), core.py (names, vault, guard, restore),
                 table.py (restoring from a table returned by another party), __main__.py (the demo)
experiment/      cases.py (tasks and ground truth), run.py (the five arrangements), report.py, models.py
tests/           unit tests; no model is called
results/         the two run files, as written
docs/            design, results, state of the art
```

## Author

Miguel Ángel Arquero · [GitHub](https://github.com/marcherramos) ·
[LinkedIn](https://www.linkedin.com/in/miguel-angel-arquero-ramos-156a1250/)

## License

[MIT](LICENSE)
