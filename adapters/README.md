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

**Submitting your adapter**

1. Add `adapters/<your-scanner>.json` and a line in this file explaining how to install the scanner.
2. Run `scanbench run adapters/<your-scanner>.json --out results/<your-scanner>.json` and include the summary in the PR.
3. Scanners that need an API key are welcome. Say so in the PR; results are run by maintainers with their own keys.

Don't tune your scanner on `corpus/`. Published results also include a holdout split whose labels aren't published (see [../docs/holdout.md](../docs/holdout.md)); your adapter runs on it unchanged.
