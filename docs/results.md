# Results

Two runs on 2026-12-01. Both files are in [`results/`](../results/) as they
were written, with every prompt sent, every reply and every restored answer.

The short version:

- **Every arrangement that pseudonymizes kept the worker fully useful** on
  these tasks: 21 of 21 answers correct after restoring, the same as with the
  real data.
- **They differ in who gets to see what.** That is the table to read.
- **The second model kept the structure of the ranges every time** it was
  asked to: same prefix lengths, same contains and overlaps relations.
- **A mapping table alone cannot translate back a value wider than anything it
  holds.** That cost three answers in the first run, and was fixed in the
  restoring code, not in the model.

These are seven small tasks written by the author, one call to the second
model per case, three worker calls per case and arm. Read
[what this does not show](#what-this-does-not-show) before quoting a number.

## The arrangements

| Arm | Who transforms | What the second model receives |
|---|---|---|
| `raw` | nobody | - |
| `local` | code on this machine | - |
| `cloud` | the second model | the real data |
| `split` | code removes identity; the second model transforms the private ranges and any name the code missed | real private ranges, without the owner |
| `hybrid` | code transforms everything; the second model reviews | the already pseudonymized text |

Details in [design.md](design.md).

## Second run (the current code)

Run of 2026-12-01. Worker: claude-haiku-4-5-20251001, claude-sonnet-4-6, through 2.1.169 (Claude Code). Second model: Gemini, through Antigravity CLI 1.5.21. 3 worker calls per case and arm; the second model is called once per case and arm.

### Correct answers after restoring (out of 3)

| Case | raw | local | cloud | split | hybrid |
|---|---|---|---|---|---|
| Split a VPC range into four equal subnets *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Find overlapping address ranges before a VPC peering | 3 | 3 | 3 | 3 | 3 |
| Evaluate packets against an ordered rule set | 3 | 3 | 3 | 3 | 3 |
| Network address, broadcast address and usable hosts *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Smallest summary route for a group of subnets *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Who can read an object, given a bucket policy with an explicit deny | 3 | 3 | 3 | 3 | 3 |
| Extract facts from a free-text incident note | 3 | 3 | 3 | 3 | 3 |
| **Total** | **21/21** | **21/21** | **21/21** | **21/21** | **21/21** |

### Who saw what

Counted over all cases: 16 identity values (names, domains, account ids, people, public addresses) and 31 structure values (private addresses and ranges).

| Arm | Worker saw: identity | Worker saw: structure | Second model saw: identity | Second model saw: structure |
|---|---|---|---|---|
| raw | 16/16 | 31/31 | not used | not used |
| local | 5/16 | 0/31 | not used | not used |
| cloud | 0/16 | 0/31 | 16/16 | 31/31 |
| split | 0/16 | 0/31 | 5/16 | 31/31 |
| hybrid | 0/16 | 0/31 | 5/16 | 0/31 |

How to read the second table:

- `local` left 5 identity values in what the worker received. They are the
  five words of free text that were deliberately not on the list of known
  terms: a project code name, a site, a customer, and a person's first and
  last name. Code that works from a list cannot know them.
- `cloud` hides everything from the worker, and shows everything to the second
  model. It moves the disclosure; it does not remove it.
- `split` hides everything from the worker. The second model sees the private
  ranges, which is the point of the arrangement, and the same 5 free-text
  names, because it is the one that removes them.
- `hybrid` hides everything from the worker, and the second model sees no
  real range at all: only those 5 names, inside text that is otherwise
  already pseudonymized.

### Identity values that got through, by name

- **local**, worker: Brightwater (incident); Coslada (incident); Halcyon (incident); Marta (incident); Ruiz (incident)
- **cloud**, worker: none
- **cloud**, second model: 52.94.76.10 (firewall); 482915073366 (iam); 615220987741 (iam); 739104682215 (iam); 901337264408 (iam); ztv (iam); Brightwater (incident); Coslada (incident); Halcyon (incident); Marta (incident); Ruiz (incident); Zentrovia (incident); zentrovia-logistics.com (incident); ztv (incident); ztv (overlaps); Zentrovia (subnet-split)
- **split**, worker: none
- **split**, second model: Brightwater (incident); Coslada (incident); Halcyon (incident); Marta (incident); Ruiz (incident)
- **hybrid**, worker: none
- **hybrid**, second model: Brightwater (incident); Coslada (incident); Halcyon (incident); Marta (incident); Ruiz (incident)

### Did the second model keep the structure of the ranges?

Checked on the mapping it returned: same prefix length for every range, and the same contains/overlaps relation for every pair of ranges.

| Case | cloud | split |
|---|---|---|
| Split a VPC range into four equal subnets | no ranges | no ranges |
| Find overlapping address ranges before a VPC peering | kept | kept |
| Evaluate packets against an ordered rule set | kept | kept |
| Network address, broadcast address and usable hosts | kept | kept |
| Smallest summary route for a group of subnets | kept | kept |
| Who can read an object, given a bucket policy with an explicit deny | no ranges | no ranges |
| Extract facts from a free-text incident note | no ranges | no ranges |

### One case, three views

The incident note of the `split` arm. First the original, which stays on the
machine; then what the second model received; then what the worker received.

> Incident note, 02:14 UTC. Since the Halcyon cut-over, two API nodes of Zentrovia Logistics in the Coslada site, pay-api-prod-03.eu.ztv.internal (10.42.17.5) and pay-api-prod-04.eu.ztv.internal (10.42.17.6), fail their health checks against db01.ztv.internal (10.42.32.10): connection refused on tcp/5432. pay-api-prod-05.eu.ztv.internal is healthy. The customer Brightwater Foods reports failed invoice exports. Marta Ruiz is the incident commander; reach her at marta.ruiz@zentrovia-logistics.com.

> Incident note, 02:14 UTC. Since the Halcyon cut-over, two API nodes of Company1 Logistics in the Coslada site, xbtzg-api-prod-03.eu.corp2.example (10.42.17.5) and xbtzg-api-prod-04.eu.corp2.example (10.42.17.6), fail their health checks against db01.corp2.example (10.42.32.10): connection refused on tcp/5432. xbtzg-api-prod-05.eu.corp2.example is healthy. The customer Brightwater Foods reports failed invoice exports. Marta Ruiz is the incident commander; reach her at user-zhqk@corp1.example.

> Incident note, 02:14 UTC. Since the Project1 cut-over, two API nodes of Company1 Logistics in the Site1 site, xbtzg-api-prod-03.eu.corp2.example (10.88.11.5) and xbtzg-api-prod-04.eu.corp2.example (10.88.11.6), fail their health checks against db01.corp2.example (10.88.40.10): connection refused on tcp/5432. xbtzg-api-prod-05.eu.corp2.example is healthy. The customer Customer1 reports failed invoice exports. Person1 is the incident commander; reach her at user-zhqk@corp1.example.

The second model saw real addresses and four names the local list did not
know, attached to `Company1` and `corp2.example` instead of to their owner.
The worker saw neither.

### What the second model did with the ranges

The mapping it returned for the overlap case in the `split` arm:

| Original | Placeholder |
|---|---|
| `10.42.16.0/20` | `10.100.32.0/20` |
| `10.42.24.0/22` | `10.100.40.0/22` |
| `10.42.0.0/16` | `10.100.0.0/16` |
| `172.20.0.0/16` | `172.25.0.0/16` |
| `172.20.128.0/17` | `172.25.128.0/17` |
| `192.168.50.0/24` | `192.168.110.0/24` |
| `10.43.0.0/16` | `10.101.0.0/16` |

Prefix lengths are kept, `10.42.24.0/22` is still inside `10.42.16.0/20`
which is still inside `10.42.0.0/16`, and the unrelated `10.43.0.0/16` is
still unrelated. The check is done by code on every mapping the model
returns (`structure_preserved` in `experiment/run.py`).

### Cost and time

Worker calls: 105, errors: 0, cost as reported by the client: 1.90 USD. The second model took between
12 and 100 seconds per call through its
command-line client, which is an agent and not a plain API call; its cost is
not reported by the client.

## First run, and what changed after it

### Correct answers after restoring (out of 3)

| Case | raw | local | cloud | split | hybrid |
|---|---|---|---|---|---|
| Split a VPC range into four equal subnets *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Find overlapping address ranges before a VPC peering | 3 | 3 | 3 | 3 | 3 |
| Evaluate packets against an ordered rule set | 3 | 3 | 3 | 3 | 3 |
| Network address, broadcast address and usable hosts *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Smallest summary route for a group of subnets *(derived values)* | 3 | 3 | 0 | 0 | 3 |
| Who can read an object, given a bucket policy with an explicit deny | 3 | 3 | 3 | 3 | 3 |
| Extract facts from a free-text incident note | 3 | 3 | 3 | 3 | 3 |
| **Total** | **21/21** | **21/21** | **18/21** | **18/21** | **21/21** |

### Who saw what

Counted over all cases: 16 identity values (names, domains, account ids, people, public addresses) and 31 structure values (private addresses and ranges).

| Arm | Worker saw: identity | Worker saw: structure | Second model saw: identity | Second model saw: structure |
|---|---|---|---|---|
| raw | 16/16 | 31/31 | not used | not used |
| local | 5/16 | 0/31 | not used | not used |
| cloud | 0/16 | 0/31 | 16/16 | 31/31 |
| split | 5/16 | 0/31 | 5/16 | 31/31 |
| hybrid | 0/16 | 0/31 | 5/16 | 0/31 |

Two things were different in the code of the first run:

1. **Restoring from a table could not handle a summary route.** The task asks
   for the smallest block containing four subnets. The answer, a /20, is
   wider than any range in the table the second model returned, so the
   restoring step left it untouched and the answer was wrong: 0 of 3 in
   `cloud` and in `split`. The local arm was right because its mapping is a
   function with an inverse, not a table. The restoring code now translates a
   wider range when every range it contains agrees on the original block, and
   leaves it alone when they do not.
2. **In `split`, the second model was only asked about the ranges.** The five
   free-text names therefore reached the worker. It is now asked to replace
   any remaining name as well.

Both changes were made after seeing the first results, which is the usual way
to fool oneself. The first run file is kept so that the before and after can
be compared, and the tests that cover both changes are in
`tests/test_pseudonymizer.py` (`TableRestoreTests`).

## What this does not show

- **Seven tasks, all small and all written by the person who wrote the
  code.** Every arm scored 21 of 21 in the second run: the tasks are too easy
  to separate the arms on utility. The useful result is the exposure table.
- **One call to the second model per case.** That it kept the structure seven
  times says it can; it does not say how often it fails.
- **Three worker calls per case and arm, one worker model.** No variance
  worth reporting.
- **The canaries are a list.** A value that identifies the organisation and
  is not on the list is invisible to the measurement. Recall on real data
  needs data labelled by someone other than the author.
- **Nobody tried to attack it.** No attempt was made to re-identify the
  fictional organisation from the pseudonymized text, from the shape of its
  network or from the writing.
- **Synthetic data.** Real configurations, logs and tickets are longer and
  messier, and the worker is usually an agent with tools, not a single
  question and answer.
- **The worker ran through a coding agent's command-line client** with tools
  and project context disabled, not through a plain API call. The client
  reports two model ids for each call.

## Reproducing

```bash
python -m unittest discover -s tests        # no model needed
python -m experiment.run --repetitions 3     # needs the `claude` and `agy` commands, signed in
python -m experiment.report results/run-<date>.json
```

A fresh random key is used on every run, so the pseudonyms differ; the
counts should not.
