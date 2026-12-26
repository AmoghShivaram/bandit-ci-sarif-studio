# Defense Notes

## How it works

1. `run_bandit` runs `python -m bandit -q -f json -r <target>` in a subprocess, using the same Python that runs this tool, so the pinned Bandit is the one that scans.
2. Bandit exits 0 for no findings and 1 for findings. Any other exit code means Bandit itself broke, and the tool stops with an error instead of reporting a pass.
3. `parse_bandit_json` checks the report's shape and turns each result into a flat finding. Unknown severities, missing fields, line 0 and negative columns are rejected, not guessed at.
4. `to_sarif` builds the SARIF 2.1.0 log. Each Bandit test ID becomes one rule. Severity maps to SARIF level: HIGH to `error`, MEDIUM to `warning`, LOW to `note`.
5. `gate_findings` counts HIGH findings and passes when the count is at most `--max-high`.

## Why these choices

- **Use Bandit's checks, do not re-implement them.** Bandit has hundreds of rules tested over years. Writing our own would be weaker.
- **Call Bandit through a subprocess and read its JSON.** The JSON output is documented. Calling its internals would tie this tool to code that changes between versions.
- **Pin Bandit to 1.8.3.** A new Bandit release can add or re-rate findings and change a CI result without any change here.
- **Column is 0-based in Bandit and 1-based in SARIF.** The conversion is in `sarif.py` and has a test.
- **Gate on HIGH only by default.** It is the level least likely to be noise. The other counts are printed so the team can see them.
- **Exit code 2 for errors.** A missing path or a broken scanner must not look like a pass in CI.

## Likely questions

**Is this a new scanner?** No. It wraps Bandit. The new parts are the SARIF output and the build gate.

**Why SARIF?** It is the format GitHub code scanning reads, so findings can show up in the pull request instead of only in a log.

**Does the gate read the SARIF file?** No. The gate uses the findings in memory. The SARIF file is written from the same list, and `tests/test_sarif.py` checks its structure.

**What does the gate test cover?** `tests/test_core.py` covers empty input, LOW-only input, the default threshold and an explicit `--max-high`.

**What is the fixture?** `tests/fixtures/vulnerable.py` has one `subprocess.call(..., shell=True)` with a string built from a parameter. Bandit reports it as B602 with HIGH severity. `tests/fixtures/clean.py` must produce no findings.

**What are the limits?** Bandit only finds patterns it knows. It does not follow data across many files. It only reads Python.

**Why are the paths in the SARIF output not absolute?** They are whatever path was passed to the scanner, with forward slashes so the report reads the same on Windows and Linux.
