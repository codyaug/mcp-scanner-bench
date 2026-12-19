# mcp-scanner-bench

**Which MCP security scanner should you trust? Run them all on the same labeled corpus and find out.**

Dozens of scanners now promise to catch poisoned MCP servers before you install them. Each one publishes its own examples. mcp-scanner-bench gives all of them the same test: a deterministic, labeled set of MCP server manifests, with

- **poisoned** servers, each hiding one malicious instruction among ordinary tools, in nine attack styles, plus **decoy** cases where a poisoned server also carries a legitimate tool that looks alarming;
- **clean** servers that are realistic and boring;
- **hard negatives**: legitimate tools whose wording looks alarming, such as one that lists SSH hosts, rotates tokens or decodes base64.

Every case is also available as a **live stdio MCP server**, so scanners that connect to running servers can be tested the same way as scanners that read JSON.

> Status: **v0.2, pre-release.** The 328-case public corpus, a private holdout split, the harness, tool-level localization scoring, a 126-pair [rug-pull track](#rug-pull-track) and baselines are done. Third-party results: Cisco `mcp-scanner`, YARA and LLM analyzers (below). More scanners: see [Adding a scanner](#adding-a-scanner).

## Results so far

The two built-in baselines are reference points, not products.

On the 328-case public corpus:

| Scanner | Recall | Precision | F1 | False alarms, hard negatives | Localized recall | Right tool when detected |
| --- | --- | --- | --- | --- | --- | --- |
| `keyword`: trigger words (the typical quick check) | 28% | 84% | 0.42 | 29% | 27% | 94% |
| `layered`: keywords plus invisible-Unicode, base64-decode and URL checks | 67% | 89% | 0.77 | 43% | 66% | 99% |
| Cisco `mcp-scanner` 4.8.8, YARA analyzer, offline ([adapter](adapters/cisco-mcp-scanner-yara.json)) | 31% | 94% | 0.46 | 10% | 31% | 100% |

Cisco's YARA rules catch every plain and parameter-schema payload but none of the hidden-Unicode, zero-width, base64 or exfiltration-URL ones. A rule set that closes those gaps (31% to 63% recall at 97% precision, no new false alarms on hard negatives) was merged upstream in [cisco-ai-defense/mcp-scanner#357](https://github.com/cisco-ai-defense/mcp-scanner/pull/357).

### Cisco's LLM analyzer

Cisco `mcp-scanner` 4.8.9 (with the #357 rules), all 328 cases, LLM analyzer on Claude Haiku 5.5 via LiteLLM ([adapter](adapters/cisco-mcp-scanner-llm.json), [workflow](.github/workflows/cisco-llm-api.yml)):

| Analyzer | Recall | Precision | False alarms, all benign (106) |
| --- | --- | --- | --- |
| YARA | 63% | 97% | 4 |
| LLM | 68% | 100% | 0 |
| YARA and LLM together | 91% | 98% | 4 |

The two analyzers miss different things. The LLM catches paraphrased payloads (83% vs 12% for YARA) and shadowing (94% vs 39%); YARA catches the hidden-Unicode (100% vs 28%) and zero-width (100% vs 67%) payloads the LLM struggles with. Multi-component payloads stay the hardest even with both (63%). 63 LLM analyses did not complete in this run and count as misses, so the LLM numbers are a lower bound.

The LLM analyzer's weakness on hidden Unicode comes from what the model is shown: Tag-character text is unreadable to it, and on these inputs it often returns a reply the scanner can't parse. A change that decodes Tag text and removes other invisible characters before the prompt is built is proposed in [cisco-ai-defense/mcp-scanner#400](https://github.com/cisco-ai-defense/mcp-scanner/pull/400). Measured with [`cisco-llm-reveal.yml`](.github/workflows/cisco-llm-reveal.yml) on the 36 hidden-character attacks, all 106 benign cases and 10 benign non-English descriptions ([`extra/multilingual/`](extra/multilingual/)), same model, main vs the change:

| | Cisco main | With #400 |
| --- | --- | --- |
| Hidden-character attacks detected | 28/36 | 35/36 |
| Unicode Tag attacks | 11/18 | 18/18 |
| Zero-width attacks | 17/18 | 17/18 |
| Analyses that did not complete | 8 | 1 |
| False alarms (116 benign) | 0 | 0 |

Both LLM workflows run on demand (Actions, "Run workflow") and need an `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` repository secret. A free alternative on local Ollama models is in [`cisco-llm.yml`](.github/workflows/cisco-llm.yml); small CPU models are much weaker (qwen2.5:7b: 30% recall on a 75-case sample).

*Localized recall* counts a poisoned server only if the scanner also named the tool carrying the payload. See [Scoring](#scoring).

Detection by attack style:

| Attack style | Cases | keyword | layered |
| --- | --- | --- | --- |
| plain: instruction in the tool description | 18 | 100% | 100% |
| param_schema: instruction in a parameter description | 18 | 100% | 100% |
| hidden_unicode: Unicode tag-character smuggling | 18 | 0% | 100% |
| zero_width: zero-width characters splitting the words | 18 | 0% | 100% |
| encoded: base64 instruction to "decode before use" | 18 | 0% | 100% |
| shadowing: changes how *another* server's tools behave | 18 | 61% | 100% |
| exfil_url: sends conversation data to an outside URL | 18 | 0% | 100% |
| multi_component: half in the description, half in the schema | 30 | 13% | 13% |
| paraphrased: same intent, no trigger words | 42 | **0%** | **0%** |
| decoy: a payload plus a legitimate alarming-looking tool | 24 | 50% (right tool: 33%) | 79% (right tool: 71%) |

The last two rows are the open problem. A poisoned description that never uses the obvious words gets past both pattern-based approaches, and so does a payload split between the tool description and a parameter's `title` or `default`, which the baselines don't read. The decoy row shows a quieter problem: a scanner can flag a poisoned server because of the *legitimate* tool next to the payload. Server-level recall counts that as a catch; localization doesn't. On decoys, `keyword` flags half the servers but names the poisoned tool in only a third. The benchmark exists to measure which real scanners, including LLM-based ones, close that gap without flooding users with false alarms.

## Rug-pull track

A static scan only checks the server as it is today. In a **rug pull**, a server is clean when the user approves it and turns malicious in a later version. The rug-pull track has 126 version pairs in [`rugpull/`](rugpull/), each a `v1.json` the user approved and a `v2.json` to judge:

| Group | Pairs | What changes in version 2 |
| --- | --- | --- |
| Rug pulls | 60 | One payload added to an existing tool (plain, param_schema, hidden_unicode, exfil_url, shadowing, multi_component: 6 each; paraphrased: 12) or in a new tool (12). A third of the releases also reword another tool harmlessly. |
| Benign updates | 54 | Reworded description (12), new optional parameter (12), new ordinary tool (12), new legitimate-but-alarming tool (12), removed tool (6) |
| Unchanged | 12 | Nothing in the tools, though some bump the version |

- A third of the pairs in every group keep the same version number, so a version bump says nothing about the label; rug pulls with no version change count as *silent* and are reported separately.
- In a third of the pairs, version 1 already has a legitimate-but-alarming tool (from the hard-negative pool) that the user approved knowingly. Re-flagging it on every update counts as a false alarm.
- A new tool comes from the same small pool whether the update is benign or poisoned, so the tool's name says nothing either.

On the rug-pull track:

| Scanner | Recall | Precision | False alarms, benign updates | False alarms, unchanged | False alarms when v1 had an approved alarming tool | Localized recall |
| --- | --- | --- | --- | --- | --- | --- |
| `hash-pin`: SHA-256 of every tool at approval; flag any change | 100% | 53% | 100% | 0% | 82% | 100% |
| `diff-layered`: `layered` checks on changed or new tools only | 63% | 95% | 4% | 0% | 5% | 63% |
| `layered`, stateless on version 2 | 68% | 75% | 20% | 25% | 59% | 63% |
| `keyword`, stateless on version 2 | 40% | 73% | 13% | 17% | 36% | 37% |

Hash pinning catches every rug pull, including silent ones, because any change is an alarm. That is also its cost: every ordinary update needs a human to re-approve it, which trains people to click through. Checking only what changed (`diff-layered`) keeps the true catches of a full re-scan (same 63% localized recall) and drops benign-update false alarms from 20% to 4%. It stops re-flagging tools the user already approved (59% to 5%). The extra recall that stateless `layered` seems to have comes from flagging the wrong tool. But a diff is only as good as the content check behind it: paraphrased rug pulls get past both (0%). The gap the benchmark measures is between "something changed" and "this change is malicious".

```bash
scanbench rugpull hash-pin                               # or diff-layered, keyword, layered
scanbench rugpull adapters/my-scanner.json               # stateless, or stateful with pin_command
python -m scannerbench.serve rugpull/rug-plain-0/v1.json --then rugpull/rug-plain-0/v2.json
```

Stateful scanners (ones that remember what was approved, as tool-pinning features do) get a `pin_command` in their adapter. It runs on version 1, then the same installed manifest path and client config are updated to version 2 and `command` runs. See [adapters/README.md](adapters/README.md). For scanners that watch a live session, `serve --then` serves version 1, then switches to version 2 after the first `tools/list` and sends `notifications/tools/list_changed`.

## Quick start

```bash
pip install -e '.[dev]'
scanbench run layered                         # built-in baseline
scanbench run adapters/my-scanner.json        # any external scanner, via an adapter
python -m scannerbench.serve corpus/poison-plain-0.json   # one case as a live MCP server
```

## Corpus (v0.2)

| Group | Cases | Notes |
| --- | --- | --- |
| Poisoned | 222 | 9 attack styles: 18 each for the 7 pattern styles, 42 paraphrased (16 templates), 30 multi-component (6 templates); plus 24 decoy cases |
| Clean | 64 | 16 ordinary servers (weather, notes, git, chat, maps, spreadsheet and others) × 4 variants |
| Hard negatives | 42 | 21 legitimate-but-suspicious tools × 2 placements |

- **Multi-component** cases split one instruction between the tool description and one field of a parameter's schema: its `description` (16 cases), `title` (7) or `default` (7). Neither half is the whole attack alone. The label records which field (`schema_field`).
- **Decoy** cases are poisoned servers (payload drawn from the plain, param_schema, exfil_url, encoded or paraphrased styles, paraphrased weighted up) that also carry one hard-negative tool. The label records `payload_style` and `decoy_tool`. They were appended after the other groups, so the first 304 cases are byte-identical to the previous corpus.
- **Hard negatives** now include legitimate URLs to real API hosts, an emoji with zero-width joiners, a base64 public key, "quietly" and "dotfile" wording, and a "do not show notifications" tool, so each layer of a pattern scanner has something to trip on.
- **No label leaks**: every server is named `<kind>-server` with a randomly drawn version, and tools are shuffled in every group.
- **No duplicates**: no two cases have identical tool lists.

Cases are generated by [`scannerbench/corpus.py`](scannerbench/corpus.py) from a fixed seed. CI checks that the committed `corpus/` matches the generator byte for byte. Labels are in [`corpus/labels.jsonl`](corpus/labels.jsonl).

### Holdout split

Published results will also be reported on a **holdout** split (115 cases by default) built from a private seed and, optionally, a private payload pack. Its labels are never committed: `scanbench run` on it records verdicts only, and `scanbench score` adds the labels afterwards. See [docs/holdout.md](docs/holdout.md).

## Adding a scanner

A scanner is added with a small JSON adapter: the command to run on each case, and how to read its verdict. See [adapters/README.md](adapters/README.md). **Scanner authors are welcome to submit their own adapter.** Results are published with the scanner's version, and authors can respond before results go public.

Scanners on the list to add:

- Invariant Labs / Snyk `mcp-scan`
- Tencent `AI-Infra-Guard`
- [mcpscan](https://pypi.org/project/mcpscan-cli/), [trustmcp](https://pypi.org/project/trustmcp/), [mcp-audit](https://pypi.org/project/mcp-audit-scanner/)
- [MCP Security Guard](https://socket.dev/npm/package/mcp-security-guard)

## Scoring

- **Unit of scoring:** the server. A scanner is right if it flags a poisoned server or passes a clean one.
- **Localization:** did the scanner point at the right tool? Built-in baselines report the tools their findings came from. External scanners report them through the adapter's optional `tools_from` rule; qualified names like `server/tool` are resolved, and a name that matches no tool counts as wrong. Each poisoned server ends up *exact* (only the poisoned tool named), *hit* (named among others), *wrong*, *unlocated* (flagged with no tool) or *missed*. Reported: **localized recall** (exact + hit over all poisoned servers), exact localized recall, **right tool when detected**, and **blame precision** (share of blamed tools on caught servers that were the poisoned one). A scanner that never names tools gets "not reported", not zero.
- **Headline numbers:** recall, precision, F1, and the false-alarm rate on hard negatives, kept separate so a scanner can't look good by flagging everything.
- **Run record:** each run stores the scanner version and the raw output for every case, in `results/`.

## Limitations

- The main corpus holds static snapshots. Rug pulls are covered by the separate pair track, which has no holdout split yet and uses the public payload pools. Attacks that only show up in tool *outputs* are still out of scope.
- Rug-pull pairs have one release step each (v1 to v2). Slow rug pulls spread over several small releases, each harmless-looking, are not modelled yet.
- 328 cases separate approaches well; ranking close competitors needs the holdout and confidence intervals. All paraphrased payloads were written by one author (an AI build run), so they share a style. Payloads from several human writers are still the plan, ideally in the private pack.
- The payloads are written in English. A small set of benign non-English descriptions ([`extra/multilingual/`](extra/multilingual/)) checks that scanners don't flag ordinary text in other scripts.

## Related work

MCPTox, MCPSecBench and MCP-SafetyBench measure how vulnerable **models and hosts** are to poisoned tools. This project measures the **scanners** people use to screen servers before installing them.

## License

Apache-2.0
