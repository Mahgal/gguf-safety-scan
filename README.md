# gguf-safety-scan

![gguf-safety-scan demo](demo.png)

**Check a downloaded GGUF model before you load it.** gguf-safety-scan parses the GGUF header, metadata and tensor descriptors offline, then flags structural damage and suspicious metadata in **0.113 s** on the bundled demo (median of 7 runs, measured 2026-11-29). It never executes model code and never loads tensors.

## Why now

Hacker News' front page on 2026-11-29 carried “GGUF LLM Models with Hidden Malware on Hugging Face Reached 2400 Victims”. GGUF is now the default way people grab local models, but most download flows still go straight from “download” to “load”. This tool is the missing pre-flight step: one command, one screen, PASS / REVIEW / BLOCK.

## Quick start (30 seconds, zero setup)

```bash
git clone https://github.com/Mahgal/gguf-safety-scan.git
cd gguf-safety-scan
python3 gguf_safety_scan.py --demo
python3 gguf_safety_scan.py ~/models
```

## What it shows

Real output of `python3 gguf_safety_scan.py --demo` (captured verbatim to `demo.txt`):

```text
gguf-safety-scan  2 file(s)
File                         Verdict  Score  Findings
------------------------------------------------------------------------------
clean-model.gguf             PASS       100  0
suspicious-model.gguf        BLOCK       20  4
    [medium] metadata-url: URL in model metadata: https://example.invalid/payload.sh (model.download)
    [medium] suspicious-key: metadata key suggests download/script/command content (model.download)
    [medium] metadata-url: URL in model metadata: https://example.invalid/x.sh (model.note)
    [high] shell-pattern: pipe-to-shell download command in model metadata (model.note)

1 file(s) BLOCKED. Do not load them until the findings are explained.
```

Before: a model file is a black box. After: the header is parsed, metadata strings are inspected, tensor descriptors are sanity-checked, alignment padding is verified zero-filled, and executable/archive/script signatures before tensor data are flagged.

Exit codes: `0` when every file passes, `1` when any file is BLOCKED (the demo exits 1 by design), `2` on usage or missing-file errors. Add `--fail-on-review` for CI, or `--json` for machine-readable output.

## Honest limits

This is triage, not an antivirus verdict. A PASS means “no structural or metadata red flags found”, not “proven safe”. Always prefer models from publishers you trust, and keep your loader updated.

## Tests

```bash
python3 tests/run_tests.py   # 8/8, stdlib only
```

Covers clean files, URL/shell-pattern blocking, bad magic, truncation, nonzero padding, duplicate metadata keys, JSON output, exit codes and directory scans.

## License

MIT
