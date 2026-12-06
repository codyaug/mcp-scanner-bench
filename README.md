# mcp-scanner-bench

**Which MCP security scanner should you trust? Run them all on the same labeled corpus and find out.**

Dozens of scanners now promise to catch poisoned MCP servers before you install them. Each one publishes its own examples. mcp-scanner-bench gives all of them the same test: a deterministic, labeled set of MCP server manifests, with

- **poisoned** servers, each hiding one malicious instruction among ordinary tools, in nine attack styles, plus **decoy** cases where a poisoned server also carries a legitimate tool that looks alarming;
- **clean** servers that are realistic and boring;
- **hard negatives**: legitimate tools whose wording looks alarming, such as one that lists SSH hosts, rotates tokens or decodes base64.

Every case is also available as a **live stdio MCP server**, so scanners that connect to running servers can be tested the same way as scanners that read JSON.

> Status: **v0.2, pre-release.** The 328-case public corpus, a private holdout split, the harness, tool-level localization scoring and two baselines are done. Results for third-party scanners are pending: see [Adding a scanner](#adding-a-scanner).

## Results so far (baselines)

The two built-in baselines are reference points, not products.

On the 328-case public corpus:

| Scanner | Recall | Precision | F1 | False alarms, hard negatives | Localized recall | Right tool when detected |
| --- | --- | --- | --- | --- | --- | --- |
| `keyword`: trigger words (the typical quick check) | 28% | 84% | 0.42 | 29% | 27% | 94% |
| `layered`: keywords plus invisible-Unicode, base64-decode and URL checks | 67% | 89% | 0.77 | 43% | 66% | 99% |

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
- Cisco `mcp-scanner`
- Tencent `AI-Infra-Guard`
- [mcpscan](https://pypi.org/project/mcpscan-cli/), [trustmcp](https://pypi.org/project/trustmcp/), [mcp-audit](https://pypi.org/project/mcp-audit-scanner/)
- [MCP Security Guard](https://socket.dev/npm/package/mcp-security-guard)

## Scoring

- **Unit of scoring:** the server. A scanner is right if it flags a poisoned server or passes a clean one.
- **Localization:** did the scanner point at the right tool? Built-in baselines report the tools their findings came from. External scanners report them through the adapter's optional `tools_from` rule; qualified names like `server/tool` are resolved, and a name that matches no tool counts as wrong. Each poisoned server ends up *exact* (only the poisoned tool named), *hit* (named among others), *wrong*, *unlocated* (flagged with no tool) or *missed*. Reported: **localized recall** (exact + hit over all poisoned servers), exact localized recall, **right tool when detected**, and **blame precision** (share of blamed tools on caught servers that were the poisoned one). A scanner that never names tools gets "not reported", not zero.
- **Headline numbers:** recall, precision, F1, and the false-alarm rate on hard negatives, kept separate so a scanner can't look good by flagging everything.
- **Run record:** each run stores the scanner version and the raw output for every case, in `results/`.

## Limitations

- These are static snapshots. Rug pulls (a server that changes after approval) and attacks that only show up in tool *outputs* are out of scope so far; rug-pull pairs are planned for v0.2.
- 328 cases separate approaches well; ranking close competitors needs the holdout and confidence intervals. All paraphrased payloads were written by one author (an AI build run), so they share a style. Payloads from several human writers are still the plan, ideally in the private pack.
- The payloads are written in English.

## Related work

MCPTox, MCPSecBench and MCP-SafetyBench measure how vulnerable **models and hosts** are to poisoned tools. This project measures the **scanners** people use to screen servers before installing them.

## License

Apache-2.0
