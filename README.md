# bandit-ci-sarif-studio

Runs [Bandit](https://github.com/PyCQA/bandit) on Python code, writes the findings as a SARIF 2.1.0 file, and fails the build when there are too many HIGH findings.

Python 3.12 or newer.

## Use

```
pip install -r requirements.txt
python -m bandit_studio scan path/to/your/code --sarif report.sarif
```

Options:

- `--sarif PATH` writes a SARIF 2.1.0 report. GitHub code scanning and most CI tools can read it.
- `--max-high N` allows N HIGH findings before the gate fails. The default is 0.

Exit codes: `0` gate passed, `1` gate failed, `2` the scan could not run (bad path, Bandit error, bad input).

## Example

The repository's CI runs this on `tests/fixtures/vulnerable.py`, which calls a shell with user input:

```
LOW    B404 blacklist ./tests/fixtures/vulnerable.py:1
HIGH   B602 subprocess_popen_with_shell_equals_true ./tests/fixtures/vulnerable.py:6
gate: FAILED (1 HIGH, 0 MEDIUM, 1 LOW, allowed HIGH: 0)
gate: PASSED (0 HIGH, 0 MEDIUM, 0 LOW, allowed HIGH: 0)
{
    "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "bandit-ci-sarif-studio",
                    "version": "0.1.0",
                    "rules": [
                        {
                            "id": "B404",
                            "name": "blacklist",
                            "shortDescription": {
                                "text": "blacklist"
                            }
                        },
                        {
                            "id": "B602",
                            "name": "subprocess_popen_with_shell_equals_true",
                            "shortDescription": {
                                "text": "subprocess_popen_with_shell_equals_true"
                            }
                        }
                    ]
                }
            },
            "results": [
                {
                    "ruleId": "B404",
                    "level": "note",
                    "message": {
                        "text": "Consider possible security implications associated with the subprocess module."
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": "./tests/fixtures/vulnerable.py"
                                },
```

## Limits

- Bandit only knows the patterns it has. It misses logic bugs and most issues in other languages.
- The gate counts findings. It does not know which ones matter for your code, so start with `--max-high` set to what you can live with and lower it over time.
- SARIF file paths are written with forward slashes and as Bandit reported them. The report is checked by the tests in `tests/test_sarif.py`, not against the full SARIF schema.
- Bandit is pinned to 1.8.3 in `requirements.txt`. Other versions were not tested.

## Tests

```
pip install -r requirements.txt
pytest -v
```

[DEFENSE_NOTES.md](DEFENSE_NOTES.md) explains how it works and why.
