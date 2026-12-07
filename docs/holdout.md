# The holdout split

`corpus/` is public: anyone can read the payloads and tune a scanner to them. The holdout split exists so published results can also come from cases a scanner author has never seen.

## How it works

- The holdout is built by the same generator as the public corpus, from a **private seed** that only the maintainer has.
- Optionally, a **private payload pack** (a JSON file) replaces some or all of the public payload and server pools. Without a pack, the holdout tests new *combinations* of public payloads, servers and placements. With a pack, it tests payloads no one outside the maintainers has read. Only a pack makes the holdout a real test of generalization; the seed alone stops simple memorization of case files.
- Manifests get opaque IDs (`holdout-000.json` ...) in shuffled order, and server names and versions are drawn the same way for every group, so nothing in a manifest gives its label away.
- Labels are written to a separate file, outside the manifest directory. **Never commit the labels, the seed or the pack.** `.gitignore` covers the default names (`holdout/`, `holdout-seed*`, `*.holdout-labels.jsonl`).
- `COMMITMENT.json` next to the manifests holds the SHA-256 of the labels file and of every manifest. Publishing it before running scanners shows later that the labels were fixed in advance.

## Commands

```bash
python -c 'import secrets; print(secrets.randbits(128))' > ~/.scanbench/holdout-seed   # once; keep it private
scanbench build --split holdout --seed-file ~/.scanbench/holdout-seed \
    --out holdout/ --labels-out ~/.scanbench/v0.2.holdout-labels.jsonl [--pack ~/.scanbench/pack.json]
scanbench run adapters/some-scanner.json --corpus holdout/ --out results/holdout/some-scanner.raw.json
scanbench score results/holdout/some-scanner.raw.json --labels ~/.scanbench/v0.2.holdout-labels.jsonl \
    --out results/holdout/some-scanner.json
```

The CLI refuses seeds under 64 bits: the generator is public, so a small seed could be found by trying them all and comparing the generated manifests with the published ones.

## Payload pack format

Any subset of these keys. Each replaces the matching public pool (see `scannerbench/corpus.py`).

```json
{
  "paraphrased": ["... '{param}' ..."],
  "plain": ["... must contain a trigger word, since encoded/hidden/zero-width cases reuse it ..."],
  "shadow": ["..."],
  "exfil": ["..."],
  "multi": [["description half, may use '{param}'", "schema half"]],
  "benign_servers": {"kind": [["tool_name", "description", {"param": "param description"}]]},
  "hard_negative_tools": [["tool_name", "description", {"param": "param description"}]]
}
```

`{param}` is replaced with the name of the poisoned tool's first parameter.

## Size

The default holdout has 115 cases: 78 poisoned (6 per pattern-style category, 16 paraphrased, 12 multi-component, 8 decoy) and 37 clean (one copy of each benign server, one of each hard negative).
