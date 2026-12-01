# Results

Three full runs on 2026-12-01, and two more of one arrangement only. The
files are in [`results/`](../results/) as they were written, with every text sent to each model, every reply and every
restored answer. The third run is the one reported; the first two are kept
because what went wrong in them is part of the result. In the tables,
"structure" means the real private addresses and ranges (the README calls
them "real ranges").

The short version:

- **Every arrangement that pseudonymizes kept the worker fully useful** on
  these tasks: 24 of 24 answers correct after translating back, the same as
  with the real data.
- **They differ in who gets to see what.** That is the table to read.
- **The second model kept the structure of the ranges every time** it was
  asked to: same prefix lengths, same contains and overlaps relations.
- **Two defects were found on the way, and neither by the score.** A lookup
  table could not translate back a value wider than anything in it (first
  run, three wrong answers). And the local code translated hosts and derived
  subnets by two rules that did not agree (found by an independent reader,
  while the score was a perfect 21 of 21).

These are eight small tasks written by the author, one call to the second
model per case, three worker calls per case and arrangement. Read
[what this does not show](#what-this-does-not-show) before quoting a number.

## The arrangements

"Worker" is the model that does the task (Claude). "Second model" is the one
that helps to pseudonymize (Gemini). The run files and the code call an
arrangement an "arm".

| Arm | Who transforms | What the second model receives |
|---|---|---|
| `raw` | nobody | - |
| `local` | code on this machine | - |
| `cloud` | the second model | the real data |
| `split` | code removes identity; the second model transforms the private ranges and any name the code missed | real private ranges, without the names the code knows |
| `hybrid` | code transforms everything; the second model reviews | the already pseudonymized text |

Details in [design.md](design.md).

## Third run (the current code)

Run of 2026-12-01. Worker: claude-haiku-4-5-20251001, claude-sonnet-4-6, through 2.1.169 (Claude Code). Second model: Gemini, through Antigravity CLI 1.5.21. 3 worker calls per case and arm; the second model is called once per case and arm.

### Correct answers after restoring (out of 3)

| Case | raw | local | cloud | split | hybrid |
|---|---|---|---|---|---|
| Split a VPC range into four equal subnets *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Find overlapping address ranges before a VPC peering | 3 | 3 | 3 | 3 | 3 |
| Evaluate packets against an ordered rule set | 3 | 3 | 3 | 3 | 3 |
| Network address, broadcast address and usable hosts *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Smallest summary route for a group of subnets *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Which derived subnet each host falls in *(derived values)* | 3 | 3 | 3 | 3 | 3 |
| Who can read an object, given a bucket policy with an explicit deny | 3 | 3 | 3 | 3 | 3 |
| Extract facts from a free-text incident note | 3 | 3 | 3 | 3 | 3 |
| **Total** | **24/24** | **24/24** | **24/24** | **24/24** | **24/24** |

### Who saw what

Counted over all cases: 16 identity values (names, domains, account ids, people, public addresses) and 37 structure values (private addresses and ranges).

| Arm | Worker saw: identity | Worker saw: structure | Second model saw: identity | Second model saw: structure |
|---|---|---|---|---|
| raw | 16/16 | 37/37 | not used | not used |
| local | 5/16 | 0/37 | not used | not used |
| cloud | 0/16 | 0/37 | 16/16 | 37/37 |
| split | 0/16 | 0/37 | 5/16 | 37/37 |
| hybrid | 0/16 | 0/37 | 5/16 | 0/37 |

How to read the second table. Every cell counts real values that reached a
model, so lower is better.

- `local` left 5 identity values in what the worker received. They are the
  five words of free text that were deliberately not on the list of known
  terms: a project code name, a site, a customer, and a person's first and
  last name. Code that works from a list cannot know them.
- `cloud` hides everything from the worker, and shows everything to the second
  model. It moves the disclosure; it does not remove it.
- `split` hides everything from the worker. The second model sees the private
  ranges, which is the point of the arrangement, **and the same 5 names next
  to them**, because it is the one that removes them. The split is only as
  good as the local list: what the list misses, the second model sees
  together with the real layout.
- `hybrid` hides everything from the worker, and the second model sees no
  real range at all. It still receives those 5 names. Compared with `local`,
  the same five values leave the machine; they go to a second provider
  instead of to the worker. A model running locally in that reviewing role
  would avoid it, and was not tested.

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
| Which derived subnet each host falls in | no ranges | no ranges |
| Who can read an object, given a bucket policy with an explicit deny | no ranges | no ranges |
| Extract facts from a free-text incident note | no ranges | no ranges |

### One case, three views

The incident note in the `split` arm. First the original, which stays on the
machine; then what the second model received; then what the worker received.

> Incident note, 02:14 UTC. Since the Halcyon cut-over, two API nodes of Zentrovia Logistics in the Coslada site, pay-api-prod-03.eu.ztv.internal (10.42.17.5) and pay-api-prod-04.eu.ztv.internal (10.42.17.6), fail their health checks against db01.ztv.internal (10.42.32.10): connection refused on tcp/5432. pay-api-prod-05.eu.ztv.internal is healthy. The customer Brightwater Foods reports failed invoice exports. Marta Ruiz is the incident commander; reach her at marta.ruiz@zentrovia-logistics.com.

> Incident note, 02:14 UTC. Since the Halcyon cut-over, two API nodes of Company1 Logistics in the Coslada site, xvfdt-api-prod-03.eu.corp2.example (10.42.17.5) and xvfdt-api-prod-04.eu.corp2.example (10.42.17.6), fail their health checks against db01.corp2.example (10.42.32.10): connection refused on tcp/5432. xvfdt-api-prod-05.eu.corp2.example is healthy. The customer Brightwater Foods reports failed invoice exports. Marta Ruiz is the incident commander; reach her at user-bhbc@corp1.example.

> Incident note, 02:14 UTC. Since the Project1 cut-over, two API nodes of Company1 Logistics in the Site1 site, xvfdt-api-prod-03.eu.corp2.example (172.22.14.5) and xvfdt-api-prod-04.eu.corp2.example (172.22.14.6), fail their health checks against db01.corp2.example (172.22.29.10): connection refused on tcp/5432. xvfdt-api-prod-05.eu.corp2.example is healthy. The customer Customer1 reports failed invoice exports. Person1 is the incident commander; reach her at user-bhbc@corp1.example.

The second model saw real addresses and four names the local list did not
know (and the word "Logistics", which the list did not cover either),
attached to `Company1` and `corp2.example` instead of to their owner. The
worker saw neither.

### What the second model did with the ranges

The mapping it returned for the overlap case in the `split` arm:

| Original | Placeholder |
|---|---|
| `10.42.16.0/20` | `10.84.32.0/20` |
| `10.42.24.0/22` | `10.84.40.0/22` |
| `10.42.0.0/16` | `10.84.0.0/16` |
| `172.20.0.0/16` | `172.24.0.0/16` |
| `172.20.128.0/17` | `172.24.128.0/17` |
| `192.168.50.0/24` | `192.168.110.0/24` |
| `10.43.0.0/16` | `10.85.0.0/16` |

Prefix lengths are kept, `10.42.24.0/22` is still inside `10.42.16.0/20`
which is still inside `10.42.0.0/16`, and the unrelated `10.43.0.0/16` is
still unrelated. The check is done by code on every mapping the model
returns (`structure_preserved` in `experiment/run.py`).

### Cost and time

Worker calls: 120, errors: 0, cost as reported by the client: 2.08 USD. The second model took between
10 and 244 seconds per call through its
command-line client, which is an agent and not a plain API call; its cost is
not reported by the client.

## The two earlier runs, and what changed after each

### First run: a table cannot translate what is not in it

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

The summary-route task asks for the smallest block containing four subnets.
The answer, a /20, is wider than any range in the table the second model
returned, so the restoring step left it untouched: 0 of 3 in `cloud` and in
`split`. The local arm was right because its mapping is a function with an
inverse, not a table. The restoring code now translates a wider range when
every range it contains agrees on the original block, and leaves it alone
when they do not.

In the same run, `split` asked the second model only about the ranges, so the
five free-text names reached the worker. It is now asked to replace any
remaining name as well.

### Second run: a perfect score over a defect

Seven tasks, 21 of 21 in every arrangement
([run file](../results/run-2026-12-01-1310.json)). The local code at that
point shuffled addresses *inside* each range with the keyed function, and
translated back what the model derived inside a range by offset. The two
rules do not agree, because the function does not preserve order. An answer
such as "host X is in the second /22", with X sent and the /22 computed by
the model, could come back as a false statement about the real network.

None of the seven tasks related a sent host to a derived subnet, so the score
did not move. Someone reading the repository cold, with no knowledge of how
it was built, found it by trying exactly that.

The fix is a design change, described in
[design.md](design.md#ranges-move-as-a-whole): a range is relocated as a
whole and addresses keep their offset inside it. The eighth task
(`host-placement`) was added to exercise the case, and `ConsistencyTests`
covers it without a model.

### After the third run: trying to break it

A second cold read was asked to break the round trip with code. The third
run's 24 of 24 again said nothing about what it found:

- A whole private block named in the text (`192.168.0.0/16`) could not be
  relocated, and what a model computed relative to it came back wrong, with
  no warning. It now warns; the limit itself cannot be removed.
- A host sent on its own, before the range that contains it, got two
  different stand-ins. It is now refused.
- A network written as an address and a dotted netmask was not recognised as
  a range. It is now.
- The guard treated a range that the key happened to leave in place as
  harmless. It no longer does, and the caller is warned.

Each has a test in `RangeLimitTests`.

A third cold read, asked for new ways to break it, found two more silent
failures: a host that had been sent came back as a different address when
the model wrote it with a prefix wider than its range, and an address
followed by a path (`http://10.42.17.5/2024/report.pdf`) was not replaced at
all. Both were one-line faults and are fixed, with tests in
`ThirdReviewTests`. The same read could not break arithmetic inside a range
that was sent, over 200 keys, and its remaining findings are now listed as
limits in the README.

Only the `local` arrangement was run again with a model after these changes,
twice ([after the second read](../results/run-2026-12-01-1356.json),
[after the third](../results/run-2026-12-01-1412.json); 24 of 24 both times).
The other four arrangements were last run with the code of the third run.
The later changes do not touch what the second model does, but they do touch
the local step of `split` and `hybrid`, which has not been re-run with a
model.

All of these changes were made after seeing results or reviews, which is the
usual way to fool oneself. The run files are kept so the sequence can be
checked.

## What this does not show

- **Eight tasks, all small and all written by the person who wrote the
  code.** Every arrangement scored 24 of 24: the tasks are too easy to
  separate them on usefulness, and a perfect score has already hidden one
  defect here. The useful result is the exposure table.
- **One call to the second model per case and run.** That it kept the
  structure in every case of three runs says it can; it does not say how
  often it fails.
- **Three worker calls per case and arrangement, one requested worker
  model.** No variance worth reporting.
- **The canaries are a list.** A value that identifies the organisation and
  is not on the list is invisible to the measurement. Recall on real data
  needs data labelled by someone other than the author.
- **Nobody tried to attack it.** No attempt was made to re-identify the
  fictional organisation from the pseudonymized text, from the shape of its
  network or from the writing.
- **The two providers are treated as not sharing what they see**, and both
  know the account that calls them.
- **Synthetic data.** Real configurations, logs and tickets are longer and
  messier, and the worker is usually an agent with tools, not a single
  question and answer.
- **The worker ran through a coding agent's command-line client** with tools
  and project context disabled, not through a plain API call. The client
  reports two model ids for each call (the requested model and a smaller one
  it uses internally), so "one worker model" means one requested model.

## Reproducing

```bash
python -m unittest discover -s tests        # no model needed
python -m experiment.run --repetitions 3     # needs the `claude` and `agy` commands, signed in
python -m experiment.report results/run-<date>.json
```

A fresh random key is used on every run, so the pseudonyms differ; the
counts should not.
