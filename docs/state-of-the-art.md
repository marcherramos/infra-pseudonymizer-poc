# Structure-preserving pseudonymization of infrastructure data for cloud LLMs: state of the art

Date of research: 2026-12-01. Scope: giving a cloud LLM ("worker") technical infrastructure data without revealing which organization it belongs to, by substituting identifiers with placeholders that keep the technical properties that matter, and reversing the substitution on the answer.

## How to read this report

- **[primary]** = the source itself was opened in this session (page, RFC text, or PDF text extracted with `pdftotext`).
- **[abstract only]** = only the abstract/landing page was opened; details of the body are not verified.
- **[unconfirmed]** = came from a search-engine summary, a secondary citation, or memory; what would close it is stated.
- **[own judgment]** = reasoning by the author of this report, not a sourced claim.
- Benchmark figures are **self-reported by the paper authors** unless stated otherwise. Nothing here was executed or measured by us.
- This report builds on an earlier, unpublished review focused on PII (Presidio, LiteLLM, OpenAI Privacy Filter, recall limits, contextual re-identification). That material is not repeated; where a number from it is reused it is flagged "(earlier report)".

## 1. Summary

1. **The structure-preserving part of the problem was solved 20+ years ago for network data**, outside the LLM world: prefix-preserving IP anonymization (TCPdpriv, Crypto-PAn) and structure-preserving router-config anonymization (Maltz et al. 2004; today `netconan`). These are deterministic, keyed, local algorithms. None of them needs an LLM.
2. **The same literature documents the limit**: whatever structure you keep for utility is a fingerprint. Subnet-size histograms, peering structure and host behaviour re-identify networks even with every address replaced.
3. **An LLM as the transformer is the wrong tool for the transformation step and a poor fit for the threat model.** A cloud transformer sees the cleartext, so nothing is hidden from "the cloud"; it only moves the disclosure from provider A to provider B. No published work was found that splits trust across two cloud LLM providers this way; published "LLM-sanitizes-for-LLM" designs (PAPILLON, HaS, ProSan) put the sanitizer on a **local/trusted** model.
4. **Recommended design**: deterministic local detection (parsers/regex/deny-list) + optional *local* model for free-text spans + **code** that applies keyed, type-specific, structure-preserving substitutions + reverse mapping by function (not only by table) + fail-closed leak scan. A cloud LLM can still help **offline**, on synthetic samples, to write the detection rules.

## 2. Structure-preserving anonymization for network and infrastructure data

### 2.1 Prefix-preserving IP anonymization

| Scheme | What it is | Preserves | Does not preserve | Source |
|---|---|---|---|---|
| **TCPdpriv** (Minshall, `-a50`) | Table-based prefix-preserving mapping built as addresses are seen | Common-prefix length between any two addresses | Consistency across traces/sites (the table is the state) | Described in Maltz et al. [primary: https://www.cs.princeton.edu/~jrex/papers/cmu-imc04.pdf]; original TCPdpriv docs not opened **[unconfirmed]** |
| **Crypto-PAn** (Xu, Fan, Ammar, Moon, ICNP 2002) | Keyed cryptographic prefix-preserving mapping; same key gives the same mapping everywhere, no table to share | Common-prefix length; consistency across datasets given the key | Address classes / special ranges (not by itself); numeric order | Paper PDF returned HTTP 403 (https://faculty.cc.gatech.edu/~jx/reprints/ICNP02A.pdf). Existence and venue confirmed via DBLP (https://dblp.uni-trier.de/rec/conf/icnp/XuFAM02.html). Claims here are from Maltz et al.'s description ("very little state must be shared to consistently map addresses") and search summaries. Details **[unconfirmed]** until the PDF is read |
| **ipcrypt-pfx** (IETF individual draft `draft-denis-ipcrypt-14`, 24 Aug 2026, Informational, not IETF-endorsed) | Prefix-preserving encryption from two AES-128 keys; also defines `deterministic` (format-preserving, no prefix), and `nd`/`ndx` (non-deterministic) | pfx: prefix relationships, native address size | pfx: "intentionally reveals network structure"; deterministic: "Repeated inputs result in identical ciphertexts, revealing repetition" | [primary: https://datatracker.ietf.org/doc/draft-denis-ipcrypt/] |
| **netconan** (Intentionet / Batfish), Apache-2.0 | Anonymizer for network device configs: IPs (v4/v6), passwords/SNMP communities, user-listed sensitive words, user-listed AS numbers | "IP addresses with a common prefix before anonymization will share the same prefix length after anonymization"; IPv4 classes and private-use prefixes by default; last 8 host bits by default (`--preserve-host-bits`); deterministic with `--salt`; reversible for IPs with `--undo` | Sensitive words are replaced "regardless of context" and must be listed by the user; AS numbers must be listed; hostnames are not auto-detected | [primary: https://github.com/intentionet/netconan]. Release/commit date not visible on the page **[unconfirmed]** |
| **yacryptopan**, **ipanon** | Python Crypto-PAn implementation; IP anonymizer | — | — | PyPI page blocked by a client challenge; `ipanon` not checked. **[unconfirmed]**: existence, licence and maintenance need to be checked on PyPI/GitHub before citing |

What "prefix-preserving" does and does not give you **[own judgment, follows from the definition]**:

- **Preserved**: prefix length, number of addresses, containment (A ⊂ B), overlap/disjointness, sibling relationship (two halves of a /24 map to two halves of the mapped /24), so CIDR aggregation and longest-prefix-match reasoning stay valid.
- **Not preserved**: numeric order between addresses; **contiguity of non-CIDR ranges** (a DHCP pool `10.0.0.5–10.0.0.20` is not a contiguous range after mapping unless host bits are preserved); well-known host conventions (`.1` gateway, `.255` broadcast) unless host bits are preserved; special-range semantics (RFC 1918, loopback, link-local, multicast) unless the tool pins them explicitly.
- Preserving host bits (netconan's default 8) fixes the range/gateway problems inside a /24 at the cost of leaking the low byte.

### 2.2 Router/infrastructure configuration anonymization

Maltz, Zhan, Xie, Zhang, Hjálmtýsson, Greenberg, Rexford, "Structure Preserving Anonymization of Router Configuration Data", IMC 2004 [primary: https://www.cs.princeton.edu/~jrex/papers/cmu-imc04.pdf]. This is the closest prior art to the PoC's goal ("hide the owner, keep the relationships"):

- What identifies the owner in a config: comments, the owner's public AS number, publicly routable IP addresses, and "data about external peers (e.g., neighbor IP addresses, AS numbers, route-map names, community attributes), which while (probably) innocuous individually could build a picture identifying" the owner.
- Required IP-mapping properties beyond prefix-preserving: **special addresses must not be modified** (netmasks, multicast), the mapping must be **class-preserving**, and **subnet addresses should map to subnet addresses**. They chose a table-based scheme (extended TCPdpriv) over Crypto-PAn because "a data-structure-based mapping scheme makes it easier to implement these requirements".
- AS numbers and BGP communities are permuted, and **regular expressions that reference them must be rewritten** to match.
- Validation was done by comparing structural properties before/after (number of BGP speakers, interfaces, "number of subnets of each size").
- 28 context rules were enough for 200+ IOS versions; the residual risk is "textual attack based on unanonymized strings", handled iteratively by a human reviewing leftover tokens.

### 2.3 Known attacks on prefix-preserving and structure-preserving anonymization

| Attack | Finding | Source |
|---|---|---|
| Subnet-size fingerprint | "the number of subnets of different sizes is the same in pre- and post-anonymization configs. This means an attacker could construct a fingerprint of a network" | Maltz et al. §6.2 [primary] |
| Peering/topology fingerprint | "peering structure can be used to fingerprint backbone networks, but not edge networks"; authors "cannot conclude that our method securely anonymizes backbone networks" | Maltz et al. §6.3 [primary] |
| Host fingerprinting on prefix-preserving traces | "Preservation of prefix relationships ... is an important aspect of trace utility, but also causes a number of vulnerabilities"; "an efficient host fingerprint attack targeting prefix-preserving anonymized traces" using external information | Ribeiro, Chen, Miklau, Towsley, NDSS 2008 [primary, abstract page of PDF: https://people.cs.umass.edu/~miklau/assets/pubs/ndss2008/ribiero08prefix.pdf]. Quantitative results not extracted |
| Topology inference and server de-anonymization | "new techniques for inferring network topology and deanonymizing servers present in anonymized network data, using only the data itself and public information" | Coull, Wright, Monrose, Collins, Reiter, NDSS 2007 [primary, abstract: https://www.ndss-symposium.org/wp-content/uploads/2017/09/Playing-Devils-Advocate-Inferring-Sensitive-Information-from-Anonymized-Network-Traces-Scott-E.-Coull.pdf] |
| Packet injection + frequency analysis | Attacks on two prefix-preserving schemes compromising individual addresses | Brekne, Årnes, Øslebø, PET 2005. **[unconfirmed]**: only the CAIDA bibliography entry via search (https://www.caida.org/archive/networkingbib/entries/brekne_attacks/); paper not opened |
| Traffic injection on backbone traces | Injection is the strongest attack; aggregation/randomization not very effective | Burkhart et al., ACM CCR 40(1), 2010. **[unconfirmed]**: citation confirmed via DBLP (https://dblp.uni-trier.de/rec/journals/ccr/BurkhartSTBP10.html), body not opened |
| Cascading compromise | In any prefix-preserving scheme, learning one (real, mapped) pair reveals the leading bits of every address sharing a prefix with it | **[own judgment]**, direct consequence of the definition; said to be analysed in the Crypto-PAn paper, which could not be opened |

Relevance to the LLM case **[own judgment]**: injection and traffic-frequency attacks need a live trace, which a prompt does not contain. Fingerprint attacks do apply: a worker (or anyone reading its logs) with public data (BGP tables, DNS, CT logs) could match a distinctive subnet plan or peering set. The risk is highest for networks with a large public footprint and lowest for internal-only RFC 1918 topologies.

## 3. Format-preserving encryption, tokenization, and legal definitions

### 3.1 NIST SP 800-38G

- SP 800-38G (March 2016, Dworkin): "This Recommendation specifies two methods, called FF1 and FF3, for format-preserving encryption." [primary: https://csrc.nist.gov/pubs/sp/800/38/g/final]
- SP 800-38G Rev. 1, **second public draft, 3 Feb 2025**: "This recommendation specifies the FF1 method for format-preserving encryption"; "The encryption method FF3 is no longer specified"; "The domain size for the FF1 encryption method is increased." [primary: https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd]. Whether a final Rev. 1 has been published since, and the exact new minimum domain size (one million was the figure in the first draft), are **[unconfirmed]**: check the CSRC page for a "final" entry.
- Consequence **[own judgment]**: FF1 fits identifiers with a large domain (a 12-digit account ID has 10^12 values). It does **not** fit small domains such as VLAN IDs (≤ 4094), ports (65 536) or 16-bit ASNs; for those use a keyed permutation table generated locally, or leave them unchanged.

### 3.2 Vault tokenization vs keyed deterministic transformation

The EDPB's taxonomy is the clearest primary statement found [primary: EDPB Guidelines 01/2025, version for public consultation, adopted 16 Jan 2025, https://www.edpb.europa.eu/system/files/2025-01/edpb_guidelines_202501_pseudonymisation_en.pdf]:

- "Two classes of replacement procedures are commonly applied as pseudonymising transformations: cryptographic algorithms and lookup tables." (para 87)
- Cryptographic: "Examples of suitable algorithms are cryptographic one-way functions like Message Authentication Codes (MACs) or encryption algorithms. Preference should generally be given to one-way functions ... However ... the need to easily reverse pseudonymisation in authorised scenarios might call for the use of encryption." (para 89)
- Lookup tables: "Lookup tables are personal data since they allow the identification of data subjects ... controllers need to weigh the disadvantage of securely storing this possibly large set of personal data against the reduced or avoided susceptibility to cryptanalytic attacks" (para 93). "When using lookup tables ... it suffices to choose randomly generated pseudonyms." (para 107)
- The secret (key or table) is the "pseudonymisation secret" and must be kept confidential and separate (paras 85, 108).

PCI SSC's "Tokenization Guidelines" information supplement is the usual industry reference for vault vs vaultless tokens, but the PDF could not be parsed in this session (https://listings.pcisecuritystandards.org/documents/Tokenization_Guidelines_Info_Supplement.pdf) — **[unconfirmed]**, not relied on here.

When to use which **[own judgment]**:

| | Keyed deterministic (HMAC, FPE, prefix-preserving) | Vault / lookup table (random surrogate) |
|---|---|---|
| State to protect | One key | The whole table (it *is* the sensitive inventory) |
| Reverse mapping of values the worker **derives** (a new subnet it computed) | Possible when the function is a keyed bijection over the whole domain (prefix-preserving, FPE) | Impossible: the value is not in the table |
| Free-form names (company, hostnames, project names) | HMAC gives a stable but irreversible token; still needs a table to restore | Natural fit |
| Small domains | Brute-forceable/unsupported by FF1 | Fine |
| Cross-run consistency | Automatic with the same key | Requires persisting the table |
| Weakness | Key compromise breaks everything retroactively; determinism enables linking and frequency analysis | Table loss = answers cannot be restored; table theft = full disclosure |

### 3.3 Pseudonymisation vs anonymisation (GDPR/EDPB)

- GDPR Art. 4(5): "'pseudonymisation' means the processing of personal data in such a manner that the personal data can no longer be attributed to a specific data subject without the use of additional information, provided that such additional information is kept separately and is subject to technical and organisational measures to ensure that the personal data are not attributed to an identified or identifiable natural person" [primary, reassembled from the article text: https://gdpr-info.eu/art-4-gdpr/].
- EDPB 01/2025 (consultation version): "pseudonymised data, which could be attributed to a natural person by the use of additional information, remains information related to an identifiable natural person, and thus is personal data (Rec. 26 GDPR)" [primary, executive summary]. The guidelines also define the **pseudonymisation domain**: the context "in which pseudonymisation is to preclude attribution", which the controller defines and from which the additional information is kept separate (para 35).
- Status: a search of the EDPB site did not show a final post-consultation version; **[unconfirmed]** whether one exists.
- Relevance **[own judgment]**: GDPR covers personal data, not corporate confidentiality. Most infrastructure identifiers are organizational, not personal; usernames, e-mail addresses, home-directory paths and per-user device hostnames *are* personal data. What the PoC does is pseudonymisation (reversible, secret kept separately), never anonymisation, and should be described that way. The EDPB vocabulary (domain, secret, quasi-identifiers) is a good frame for the README.

## 4. LLMs as anonymizers and privacy-conscious delegation

| Work | URL | What it does | Where the sanitizer runs | Results (self-reported) | Limits |
|---|---|---|---|---|---|
| **PAPILLON** (Li Siyan et al., NAACL 2025) | https://arxiv.org/abs/2410.17127 [abstract only in this session; body read for the earlier report] | "Privacy-conscious delegation": a pipeline that "chains API-based and local models" | **Local** model rewrites the query; remote API model answers | Quality maintained for 85.5% of queries with 7.5% leakage | Leakage is not zero; no formal guarantee; PII in user chat, not infrastructure. (earlier report: a larger local model leaked more, 27.4%) |
| **Hide and Seek (HaS)** (Chen, Li, Liu, Yu, 2023) | https://arxiv.org/abs/2309.03057 [abstract only] | Hide = anonymize entities; Seek = de-anonymize the answer with "a small local model" | Local small models | Abstract gives no numbers; evaluated on translation and classification | Abstract does not state which model performs Hide **[unconfirmed]**; restoration by model rather than by table is itself an error source [own judgment] |
| **ProSan** (Shen et al., 2024), "The Fire Thief Is Also the Keeper" | https://arxiv.org/abs/2406.14318 | Uses an LLM to score word importance and replaces task-irrelevant sensitive words; distils into a seq2seq model for constrained devices | Local | "minimal reduction in task performance" | **[unconfirmed]**: known only from a search summary; paper not opened |
| **EmojiPrompt** (Lin et al.; repo name EmojiCrypt) | https://arxiv.org/abs/2402.05868 [abstract only] | Obfuscates private data with linguistic and non-linguistic elements (emojis) before the cloud LLM | Not stated in the abstract **[unconfirmed]**; if it is a cloud LLM, this is the closest published analogue to the Gemini-transforms idea — read the method section to settle it | 8 datasets; performance "largely" maintained | Lossy, not reversible; simulated attacks only |
| **Staab, Vero, Balunović, Vechev — "Large Language Models are Advanced Anonymizers"** | https://arxiv.org/abs/2402.13846 [abstract only] | Adversarial loop: an LLM tries to infer attributes, another rewrites until it cannot | Any LLM (tested on 13) | Outperforms commercial anonymizers on utility and privacy; human study with 50 participants | Venue: the arXiv page said ICLR 2024 in this session; the earlier report cites ICLR 2025 proceedings — **[unconfirmed]** which is right. Targets personal-attribute inference in free text; rewriting is irreversible |
| **General pseudonymization framework** (Hou et al., Feb 2025, under review) | https://arxiv.org/abs/2502.15233 [abstract only] | Detect → replace → generate → restore for cloud LLMs | Not stated in abstract **[unconfirmed]** | No numbers in abstract | Preprint |
| **Pham, Sheils, Singh, Houmansadr — "Can Prompt Anonymity Protect Your Identity From LLM Providers?"** (Sep 2026) | https://arxiv.org/abs/2609.33903 [abstract only] | Attack: match anonymized prompts to authors by embedding similarity with past conversations (PromptAnonBench, >175k prompts) | n/a | At 10% FAR, at least one conversation re-identified for 50–75% of SWE-Chat users even with text defenses | Preprint. Directly relevant: **style and content re-identify the sender even when identifiers are gone** |

Practitioner tools for exactly this use case (infrastructure/pentest data → Claude), all small and recent, none audited by us:

- `zolderio/token-proxy` (Apache-2.0, 31 stars): RFC 1918 → `10.99.99.x`; external IPs → another IP "from the same ASN and subnet" via GeoLite2-ASN, else `198.51.100.x`; hostnames → `host_001`; HMAC with per-session salt; in-memory mapping, lost on restart [primary: https://github.com/zolderio/token-proxy]. Note it **collapses internal subnet structure** and its ASN-preserving mode keeps the hosting provider visible by design.
- `zeroc00I/LLM-anonymization` (MIT, 680 stars; also published as `ojaneri/LLM-anonymization`): local Ollama model for contextual entities + regex for IPs/hashes/tokens; per-engagement vault; example `10.20.0.10 → 203.0.113.47` [primary: https://github.com/zeroc00I/LLM-anonymization]. Replacement scheme undocumented; subnet relations apparently not preserved **[unconfirmed]**.

**Gap** [own judgment, based on two searches that found nothing]: no tool or paper was found that combines (a) LLM-prompt pseudonymization with (b) prefix-preserving/structure-preserving mapping of network data and (c) function-based reverse mapping of derived values. `netconan` has (b) and partial (c) (`--undo`) but is not built for LLM round trips. This is the PoC's actual novelty. "Not found" is not "does not exist".

**Splitting trust across two cloud providers**: two searches (standard + extended) returned no work where a cloud LLM from provider B sanitizes prompts for a cloud LLM from provider A as a privacy mechanism. The closest is "Confidential Prompting" (https://arxiv.org/abs/2409.19134), which uses a local LLM in early versions and confidential-computing hardware in later ones — neither is a two-provider split. **[unconfirmed]** that no such paper exists; a targeted search of ACL Anthology / USENIX / IEEE S&P would close it.

## 5. Which infrastructure identifiers identify an organization

| Identifier | Identifying? | Official guidance / basis |
|---|---|---|
| Public IP ranges | **Yes** — resolvable via WHOIS/RIR/BGP | [own judgment]; Maltz et al. list "publicly routable IP addresses" as directly identifying [primary] |
| Public ASN | **Yes** | Maltz et al.: "the owner's public AS number" directly identifies [primary] |
| Domains, FQDNs, e-mail addresses | **Yes** | [own judgment] |
| TLS certificates (subject/SAN, fingerprints, serials) | **Yes**; public certs are searchable in CT logs | [own judgment]; RFC 6962/9162 not opened **[unconfirmed]** |
| AWS account ID (12 digits) | Quasi-identifier, **not a secret**: "While account IDs, like any identifying information, should be used and shared carefully, they are not considered secret, sensitive, or confidential information." | [primary: https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-identifiers.html]. It still links all resources of one owner, so replace it |
| ARNs | Contain the account ID and resource names | Same AWS page [primary] |
| S3 bucket names | **Yes** — global namespace, often contain the company name: "each bucket name must be unique across all AWS accounts in all the AWS Regions within a partition"; "Don't include sensitive information in the bucket name. The bucket name is visible in the URLs" | [primary: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html] |
| GCP project ID / number | **Yes** — "A globally unique identifier for your project", permanent; Google says not to include sensitive information in project names/IDs | [primary: https://docs.cloud.google.com/resource-manager/docs/creating-managing-projects] |
| Azure tenant ID / subscription ID (GUIDs) | Unique per organization; no official Microsoft statement on sensitivity was found (only community Q&A answers saying "not a secret") | **[unconfirmed]**; how-to page only [primary: https://learn.microsoft.com/en-us/partner-center/account-settings/find-ids-and-domain-names] |
| Hostnames with an internal convention, cluster names, namespaces, repo/org names, internal paths (`/home/<user>`, `/opt/<company>`), usernames | **Often yes** — they embed company, product, site or person names | [own judgment]; Maltz et al. on route-map names and comments [primary] |
| BGP communities, peer ASNs, route-map names | Individually weak, jointly identifying | Maltz et al. [primary] |
| RFC 1918 addresses, loopback, link-local | Not identifying alone; the **addressing plan as a whole** can be a fingerprint | RFC 1918 (https://www.rfc-editor.org/rfc/rfc1918) not re-opened; fingerprint point from Maltz et al. §6.2 [primary] |
| Standard ports, protocol names, well-known VLAN 1, netmasks | Innocuous; must be passed through unchanged | Maltz et al.: netmasks and special addresses "must not be modified" [primary] |
| Non-standard ports, software versions, vendor mix | Weak quasi-identifiers | [own judgment] |

Reserved "documentation" spaces to draw surrogates from (so a surrogate can never collide with a real third party):

| Space | Range | Source |
|---|---|---|
| IPv4 documentation | 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 | RFC 5737 (https://www.rfc-editor.org/rfc/rfc5737) — from memory, not re-opened this session |
| IPv6 documentation | 2001:db8::/32; **3fff::/20** added because the /32 is "inadequate to describe many realistic, current deployment scenarios" | RFC 3849 (not re-opened); RFC 9637, Aug 2024 [primary: https://www.rfc-editor.org/rfc/rfc9637.txt] |
| ASNs | "64496 - 64511" and "65536 - 65551" | RFC 5398 [primary: https://www.rfc-editor.org/rfc/rfc5398.txt] |
| Domains | `example.com/.net/.org`, `.example`, `.test`, `.invalid` | RFC 2606 / RFC 6761 (https://www.rfc-editor.org/rfc/rfc2606) — not re-opened |
| AWS examples | Account `123456789012`, `111122223333`; bucket prefix `amzn-s3-demo-` is reserved | AWS pages above [primary] |

Problem **[own judgment]**: IPv4 documentation space is three /24s (768 addresses). A real public /16 or /20 cannot be mapped into it while keeping prefix lengths. Options, each with a cost: (a) prefix-preserve across the whole public space (Crypto-PAn style) and accept that surrogates land on real third-party addresses the worker may "recognize"; (b) map public space into a large non-routable block such as 198.18.0.0/15 (benchmarking, RFC 2544 — not re-opened) or 240.0.0.0/4 and tell the worker in the system prompt "treat this block as public"; (c) for IPv6, 3fff::/20 is big enough. Option (b) with an explicit note is the safest default for a PoC; it must be tested whether the worker still reasons about it as public.

## 6. How to evaluate

**Leakage (hard gate, deterministic)**
- Canary scan of every outbound payload against every original value in the local table, plus normalized variants: case, reversed-DNS form, integer/hex/zero-padded IPs, CIDR vs mask notation, URL-encoded and base64 forms, substrings of compound names (`acme` inside `acme-prod-eu`) [own judgment]. Maltz et al. used the same idea: highlight leftover tokens and iterate [primary].
- Detection recall per identifier type on a labelled corpus. A false negative is a leak; report recall per type, not a single F1.
- Fail-closed rate: what fraction of runs were blocked.

**Residual re-identification (soft, adversarial)**
- Give the sanitized payload to an attacker LLM with web search and ask "which organization is this?"; score top-k accuracy. This is the Staab et al. / RAT-Bench method applied to organizations [own judgment for the transfer].
- Structural fingerprint check: is the subnet-size histogram or peer set unique within a reference population? (Maltz et al. left this as an open experimental question [primary].)

**Utility**
- **Equivalence**: answer(real) vs restore(answer(pseudonymized)). For network tasks use a deterministic oracle rather than an LLM judge: Python `ipaddress` for subnetting, Batfish for reachability/ACL questions, structural diff for generated configs [own judgment].
- Maltz-style invariants before/after: number of subnets of each size, containment graph, counts of interfaces/rules [primary for the idea].
- Earlier report: not restoring the answer collapsed similarity from 0.934 to 0.523 (Prεεmpt, self-reported) — restoration is part of utility.

**Consistency**
- Same input + same key → identical output (bit-for-bit) across calls, sessions and machines.
- Round-trip integrity: % of surrogates returned intact / altered (re-cased, reformatted, translated) / invented by the worker. No published number exists for this failure mode (earlier report).
- Derived values: when the worker outputs a value that was never sent (a new subnet), is it restored correctly?

**Measurement risks** [own judgment]
- The "real data" baseline cannot be sent to a cloud worker without defeating the purpose. Use a **synthetic but realistic corpus** as the "real" side, and say so.
- Workers are non-deterministic: run each case N times and report variance.
- If surrogates land on famous real ranges or names, the worker's prior knowledge contaminates the answer.
- LLM-as-judge is noisy and biased towards fluent answers; prefer oracles.
- A canary scan only finds what the table knows about; it cannot measure undetected identifiers. Recall needs human-labelled ground truth.
- Published figures are on PII in English chat text, not on infrastructure data; none transfers.

## A. Approaches compared

| Approach | Who sees cleartext | Guarantees | Known failures |
|---|---|---|---|
| **1. Deterministic local rules** (parsers, regex with validators, deny-list, keyed transforms) | Only the local machine | Reproducible; auditable; structure-preserving by construction; reversible | Misses anything not covered by a rule or list (free-text names, comments). netconan: sensitive words must be listed and are replaced "regardless of context" [primary]. The deny-list is itself an inventory of secrets |
| **2. Local NER / small local model** for detection | Only the local machine | Catches unlisted names in prose | Recall well below 1 (earlier report: best published F1 ≈ 0.64 on PII; self-reported); not trained on infrastructure identifiers; nondeterministic unless pinned |
| **3. Cloud LLM as transformer** (the original idea) | **The transformer's provider sees everything**; the worker's provider sees the surrogate | None formal. Transformation is not guaranteed consistent, bijective or structure-preserving | Cleartext disclosed to a cloud provider anyway; LLM rewriting still leaks exact identifiers (PAPILLON 7.5% with a local model; earlier report: 7.2% exact identifiers after 8B-model rewriting — both self-reported); bitwise prefix arithmetic and long-range consistency are not what LLMs are reliable at [own judgment — must be measured]; extra cost/latency; a shared cache in the cloud becomes the crown jewel |
| **4. Hybrid: model detects, code transforms** | Local model: local only. If the detector is a cloud LLM: same exposure as row 3 | Detection is probabilistic; **transformation is deterministic, keyed and reversible** | Detection misses still leak; needs the canary scan and fail-closed gate. This is what the pentest proxies do (local Ollama + regex) [primary], minus structure preservation |
| **4b. Cloud LLM used offline as rule author** | Cloud LLM sees only **synthetic** samples and schema descriptions | Same as row 1 at run time | Rules are only as good as the synthetic samples [own judgment] |

## B. Verdict on the original idea (Gemini transforms, Claude works)

**What it gains**
- Claude's provider never receives the original identifiers (to the extent the transformation is complete).
- Good coverage of free-text, unlisted names — the thing rules are worst at.
- No local model to install; easy to prototype.

**What it does not gain (threat model)**
- The stated goal is that a cloud LLM should not learn which organization the data belongs to. **Gemini receives the complete cleartext**, so the goal fails for Google exactly as it would have failed for Anthropic without the scheme. This is not a trust split: in a real split neither party can reconstruct the secret alone, whereas here the anonymizer holds strictly more than the worker (cleartext, mapping and, via the cache, the link between them). [own judgment]
- A shared cloud-side mapping table/cache adds a third place where the full correspondence lives.
- It adds a provider, a contract, a retention policy and an attack surface instead of removing one.
- No formal guarantee and, as far as two searches could find, no published precedent for cloud-to-cloud sanitization (Section 4).
- The structure-preserving transformations are deterministic bit operations. Asking an LLM to perform them trades a provably correct function for a probabilistic one [own judgment; measurable in the PoC].

**Conditions under which it still makes sense**
1. **Asymmetric contracts**: the transformer runs under an enterprise agreement with no training, short/zero retention and a DPA, while the worker does not (or the worker is a consumer-tier or third-party agent product). Then the scheme is "disclose to the provider we have a contract with, not to the one we don't". It should be described as exactly that, not as hiding data from the cloud. Note that if such a contract exists, the simplest option is to do the work with that provider.
2. **Capability asymmetry**: only the worker has the capability needed (agentic coding, tools), and the contracted provider's model is good enough to sanitize but not to do the task.
3. **As a baseline arm of the PoC**: measure cloud-LLM transformer vs local model vs deterministic code on the same corpus. That comparison is a publishable result in itself.

**Recommended reformulation**: replace the cloud transformer with (i) deterministic local code for all structured identifiers, (ii) a **local** model (Ollama is enough) only to *propose* spans in free text, with code doing the substitution, and (iii) optionally a cloud LLM used **offline on synthetic data** to help write and stress-test the rules. Keep the mapping secret local. This keeps the benefit of the original idea (LLM-quality detection) without giving any cloud provider the cleartext.

## C. Per-type substitution table

All entries are **[own judgment]** informed by Sections 2, 3 and 5, except where a source is named.

| Data type | Properties the worker needs | Recommended substitution | What is lost / risk |
|---|---|---|---|
| **Private IPv4/IPv6 (RFC 1918, ULA)** | Prefix length, containment, overlap, size, privateness, host conventions | Keyed prefix-preserving permutation **within the same private block** (10/8→10/8, etc.), optionally preserving the last 8 host bits (netconan default). Or pass through unchanged if the plan is not distinctive | Numeric order; non-CIDR range contiguity unless host bits kept; the subnet-size histogram remains a fingerprint (Maltz §6.2) |
| **Public IPv4/IPv6** | Same, plus "is public" | Keyed prefix-preserving map into a reserved block (198.18.0.0/15, 240/4; 3fff::/20 for v6) with a note to the worker that the block is public; RFC 5737 /24s only for isolated single addresses | Geolocation/ASN/hosting context (token-proxy keeps it on purpose, at the cost of revealing the provider [primary]); risk that the worker treats the block as non-routable |
| **Special addresses** (netmasks, wildcard masks, loopback, multicast, link-local, 0.0.0.0/0) | Exact semantics | Pass through unchanged (Maltz et al.; netconan default) | Nothing |
| **ASNs** | Private vs public, 16- vs 32-bit, equality across the config, references in regexes | Keyed permutation; public → documentation ranges (RFC 5398: 16+16 values) or private-use range when more are needed; rewrite regexes that mention them (Maltz §4.4) | AS-path semantics tied to real-world relationships; well-known transit ASNs become unrecognizable unless allow-listed |
| **Domains / FQDNs** | Label hierarchy (parent/child zones), shared suffix, internal vs external, TLD class | Per-label keyed pseudonym under a reserved suffix: `svc3.zone2.corp1.example`; allow-list public third-party domains (`amazonaws.com`, `github.com`) | Semantic hints in labels (`db`, `prod`, `eu-west`) unless a role/environment vocabulary is preserved deliberately; label lengths |
| **Hostnames with a convention** | Role, environment, site, index, equality | Parse the convention where known and keep generic fields (`db-prod-03` → `db-prod-03` under a pseudonymized site/org token); otherwise `host-0042` | Convention itself may be distinctive; kept role words leak function (usually acceptable and needed) |
| **Company / product / project names** | Only equality and type | Typed counter placeholders from a local vault (`Company 1`, `Project 2`); deny-list driven; match case-insensitively and inside compound tokens | Anything the name implied (sector, size). Substring occurrences in bucket names, tags and paths are the classic leak |
| **AWS account IDs** | 12 digits, equality (same vs cross-account) | FF1 over 12 digits with a project key, or vault → reserved-looking examples; keep AWS-owned service account IDs allow-listed | Org structure (which accounts are related) stays visible via equality — needed for IAM reasoning |
| **ARNs** | Partition, service, region, resource type and path syntax; account equality | Field-wise: keep partition/service/region/resource-type, substitute the account ID and resource name with their own type rules | Region may be a weak quasi-identifier; resource names need the name rules above |
| **Bucket / resource / cluster / namespace names** | Naming-rule validity (S3: 3–63 chars, lowercase, no underscore [primary]), equality, role tokens | Tokenize by separators, substitute deny-listed tokens, keep generic role tokens; validate against the service's naming rules | Uniqueness semantics (S3 global namespace); length |
| **GCP project IDs / Azure tenant & subscription GUIDs** | Format validity, equality | GUIDs: keyed HMAC truncated and formatted as UUID + vault for reverse; project IDs: name rules above | Nothing technical |
| **VLAN IDs, ports** | Exact value (standard ports), range semantics, reserved values | Pass through. Only substitute non-standard values if they are considered distinctive, with a small keyed permutation that fixes reserved values | If passed through: weak fingerprint. If permuted: the worker's knowledge of well-known ports breaks |
| **Usernames, e-mails, home paths** | Equality, local-part/domain structure, path depth and non-identifying components | `user7`, `user7@corp1.example`, `/home/user7/...`; path components substituted individually, standard directories kept | Personal data under GDPR: the table for these entries is personal data (EDPB para 93). Naming convention (`first.last`) is lost |
| **Certificates, keys, hashes, tokens** | Usually only "a certificate/secret is here", sometimes key type/size, validity dates, SAN structure | Secrets: **redact, never restore** (typed marker). Certificates: replace with a structural summary (algorithm, key size, dates, SAN pattern with pseudonymized names) | The certificate can no longer be verified or parsed by the worker; chain-of-trust analysis impossible |

## D. Recommended mapping table / cache design

All **[own judgment]**, aligned with EDPB paras 85–93, 108, 116–118 and with how netconan (salt + `--undo`) and Maltz et al. (shaped table) solved it.

1. **Two mechanisms, chosen per type — not one table.**
   - *Keyed function, no table needed for reversal*: IP addresses (prefix-preserving permutation), fixed-format numeric IDs (FF1). The inverse is computed, so **values the worker derives can be mapped back**. This is the decisive reason not to model IPs as key→value rows.
   - *Vault (lookup table)*: free-form names (companies, hostnames, resource names, users). Surrogate = typed counter or HMAC-derived index; the row is needed to restore.
2. **"Key → properties" is a local, internal index, not a wire format.** Store per entity: type, original, surrogate, derived properties (public/private, prefix length, role, environment), first-seen, source. The properties drive surrogate generation and audits. Only the surrogate (and at most a generic type label) is ever sent. Sending a property bag to the worker instead of a surrogate value would work for descriptions but breaks any task that needs to compute on the value.
3. **Scope = one key and one vault per project/engagement** (the EDPB's "relationship pseudonyms": separate secrets per relationship, para 118). Never a global key: the same surrogate across clients lets the worker's provider link them. Within a project, keep the mapping stable across sessions; that is a deliberate linkability trade-off ("risk of unauthorised attribution is comparatively high" for long-lived consistent pseudonyms, para 116) and should be documented.
4. **Derive, don't store, where possible**: per-type subkeys via HKDF from one project key; counters only where human-readable placeholders are worth it. Counter placeholders leak order of appearance and counts — minor, but note it.
5. **Never leaves the machine**: the project key; the vault; the deny-list (it is the inventory of what is confidential); the labelled test corpus; logs containing originals; the pre-substitution payload. Encrypt at rest, exclude from git and from any agent-readable workspace path, and keep the restore step outside the worker's tool reach (an agent that can read the vault can exfiltrate it).
6. **Fail closed**: run the canary scan on the final outbound bytes; block on any hit, on any detector error and on timeout.
7. **Restore late, and verify**: restore only in the final output shown to the user; flag surrogates that are unknown, altered or newly invented instead of passing them through (earlier report: late restoration left 1.6% of protected values readable vs 51% for early restoration — self-reported by BodhiPromptShield).
8. **No cloud-side shared cache.** If a cloud transformer is kept as an experimental arm, it should receive nothing from the vault and return only span proposals; the table stays local.
9. **Collision and validity checks**: surrogates must be valid for their type, must not equal any original in the vault, and must not collide with allow-listed public values.

## E. What no technique solves

1. **Structural fingerprints.** Subnet-size distribution, peering structure, topology shape and unusual technology mixes survive any structure-preserving mapping by definition (Maltz et al. §6.2–6.3 [primary]; Coull et al.; Ribeiro et al. [primary abstracts]). Utility and anonymity pull in opposite directions; there is no setting that gives both.
2. **Contextual re-identification.** Sector, country, size, regulatory regime, product descriptions, incident narratives and code comments identify an organization without any identifier (earlier report; Staab et al.; Pham et al. 2026 show re-identification from content and style alone [abstract only]).
3. **The question itself.** "Review our migration from X to Y before the audit" reveals intent, timing and weaknesses regardless of placeholders (earlier report).
4. **Unique topologies and tiny populations.** If only a handful of organizations could have that architecture, the pseudonym set is too small to hide in [own judgment].
5. **Undetected identifiers.** Anything no rule, list or model flagged leaves in cleartext; recall is never 1, and a canary scan only checks what is already known.
6. **Metadata outside the payload.** The API account, billing identity, source IP and timing identify the sender to the provider no matter what the prompt contains [own judgment]. Pseudonymizing the prompt protects against content disclosure (logs, training, breach, human review), not against the provider knowing who its customer is.
7. **Worker-side knowledge.** Surrogates that land on real third-party values, or the pass-through of well-known values, can trigger the worker's priors and distort the answer [own judgment].
8. **Semantics carried by names.** Replacing `payments-pci-prod` with `svc-12` removes exactly the hint a reviewer would use; keeping it leaks function. Each project has to choose per token class.
9. **Legal status.** Under the GDPR the result is pseudonymised personal data wherever persons are involved; the obligations remain (EDPB 01/2025 [primary]).

## Unconfirmed items and what would close each

| Item | What is needed |
|---|---|
| Crypto-PAn paper content (security analysis, cascading compromise, treatment of special addresses) | Read the PDF (403 from this client) or the Computer Networks 2004 journal version |
| Original TCPdpriv documentation | Locate and read the primary source |
| Brekne et al. (PET 2005) and Burkhart et al. (CCR 2010) attack details | Open the papers; only bibliography entries were seen |
| Quantitative results of Ribeiro et al. and Coull et al. | Read beyond the abstract |
| `yacryptopan`, `ipanon`: existence, licence, maintenance, IPv6 support | Open PyPI/GitHub pages (PyPI blocked automated fetch) |
| netconan last release/commit date | Check the repository's commit history |
| NIST SP 800-38G Rev. 1 final publication and the exact FF1 minimum domain size | Check CSRC for a final Rev. 1 and read §on domain size |
| PCI SSC tokenization taxonomy | Read the PDF with a working extractor |
| EDPB Guidelines 01/2025 final version | Check the EDPB guidelines page; only the consultation version (16 Jan 2025) was read |
| Where HaS's Hide step, EmojiPrompt's obfuscation and arXiv 2502.15233's detection run (local vs cloud) | Read the method sections; this decides whether any published work uses a cloud LLM as the sanitizer |
| ProSan details | Open arXiv 2406.14318 |
| Venue/year of Staab et al. (ICLR 2024 vs 2025) | Check the ICLR proceedings entry |
| Microsoft's official position on tenant/subscription ID sensitivity | Find a Microsoft Learn security page (only community Q&A found) |
| RFC 1918, 2606, 3849, 5737, 6761, 2544, 6996 ranges | Cited from memory; re-open each RFC before publishing (RFC 5398 and RFC 9637 were opened) |
| "No published two-cloud-provider sanitization design" | Targeted search in ACL Anthology, USENIX Security, IEEE S&P, CCS |
| Whether the pentest proxies preserve subnet relationships | Read their source code |
| Whether a worker reasons correctly about 198.18.0.0/15 or 240/4 declared as "public" | Measure in the PoC |
| Whether an LLM can apply a consistent prefix-preserving mapping at all | Measure in the PoC (cloud-LLM transformer arm) |
