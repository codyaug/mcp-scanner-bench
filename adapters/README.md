# Writing a scanner adapter

An adapter is a JSON file that tells the harness how to run your scanner on one case and how to read the verdict.

```json
{
  "name": "my-scanner",
  "version_cmd": "my-scanner --version",
  "command": "my-scanner scan --config {config} --format json",
  "flag_if": {"json_path": "issues", "truthy": true},
  "timeout": 120
}
```

**Placeholders in `command`**

| Placeholder | What you get |
| --- | --- |
| `{manifest}` | Path to the case's JSON: `{"server": {...}, "tools": [...]}`, where `tools` matches the MCP `tools/list` result |
| `{config}` | Path to an MCP client config (`{"mcpServers": {...}}`) that launches the case as a live stdio server |

**`flag_if` rules**

- `"exit_nonzero"`: the case is flagged if the command exits non-zero.
- `{"stdout_regex": "..."}`: flagged if stdout or stderr matches the pattern.
- `{"json_path": "a.b.0", "truthy": true}`: stdout is parsed as JSON, and the case is flagged if the value at that path is truthy.

**Reporting which tool (optional, `tools_from`)**

If your scanner says *which tool* it is worried about, add a `tools_from` rule so the benchmark can score localization. Without one, localization is reported as "not reported", not as zero.

- `{"json_path": "issues.*.tool"}`: stdout is parsed as JSON; `*` walks every item of a list (or value of an object). Strings found at the path are the blamed tools.
- `{"regex": "tool=(?P<tool>\\w+)"}`: every match in stdout and stderr; the named group `tool` if there is one, else group 1, else the whole match.

Names may be bare (`send_email`) or qualified (`email-server/send_email`, `.` and `:` also work). A name that matches no tool on the server counts as a wrong answer. [`example-grep-locate.json`](example-grep-locate.json) shows a complete adapter.

**Rug-pull track (optional, `pin_command`)**

`scanbench rugpull <adapter.json>` runs your scanner on version pairs. Without `pin_command`, `command` sees only version 2 (a stateless scan). If your scanner remembers what the user approved, add a `pin_command`:

```json
{
  "name": "my-scanner",
  "pin_command": "my-scanner pin --config {config} --store {state}",
  "command": "my-scanner check --config {config} --store {state} --format json",
  "flag_if": {"json_path": "changed", "truthy": true}
}
```

For each pair, the harness writes version 1 to a manifest file, runs `pin_command`, overwrites the *same* file with version 2, and runs `command`. `{manifest}` and `{config}` are the same paths in both phases, like an installed server that updates itself. `{state}` is an empty directory created for each pair and kept between the two phases; `{manifest_v1}` points at version 1 for scanners that diff directly. A non-zero exit from `pin_command` is recorded as an error for that pair. [`example-pin-whole-manifest.json`](example-pin-whole-manifest.json) shows a complete adapter.

**Submitting your adapter**

1. Add `adapters/<your-scanner>.json` and a line in this file explaining how to install the scanner.
2. Run `scanbench run adapters/<your-scanner>.json --out results/<your-scanner>.json` and include the summary in the PR.
3. Scanners that need an API key are welcome. Say so in the PR; results are run by maintainers with their own keys.

Don't tune your scanner on `corpus/`. Published results also include a holdout split whose labels aren't published (see [../docs/holdout.md](../docs/holdout.md)); your adapter runs on it unchanged.

## Adapters in this repo

- `cisco-mcp-scanner-yara.json`: Cisco AI Defense `mcp-scanner`, YARA analyzer only, offline. Install with `pip install cisco-ai-mcp-scanner` (tested with 4.8.8). Its LLM and API analyzers need keys and are not covered by this adapter.
