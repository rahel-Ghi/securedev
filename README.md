# SECUREDEV

## What SECUREDEV is

**SECUREDEV** stands for *secure development*: checking code for security problems while you build it.
It is a small DevSecOps scanning platform. It runs several security scanners (Gitleaks, Trivy,
Semgrep, Hadolint and ZAP) through a tiny core, with one plug-in per tool, and puts all their
results into one place.

| Scanner | What it looks for |
|---|---|
| Gitleaks | Passwords and keys left in the code |
| Trivy | Libraries with known vulnerabilities |
| Semgrep | Dangerous patterns in the source code |
| Hadolint | Mistakes in Dockerfiles |
| ZAP | Problems in a running web application |

How it works: each scanner is a small plug-in. Its output is converted into the same
finding format. The core then removes duplicates, ranks the findings by risk, and gives a simple pass/fail result (the "gate") that a CI pipeline can use.

## The parts of the project

| Part | Files | What it does |
|---|---|---|
| Core | `core/plugin.py`, `registry.py`, `config.py`, `finding.py` | Defines what a scanner plug-in must do, finds the plug-ins, reads the YAML config, and defines the common finding format |
| Core | `orchestrator.py`, `dedup.py`, `risk.py`, `gate.py` | Runs the scanners, removes duplicates, ranks by risk, decides pass or fail |
| Core | `report.py`, `summary.py`, `cli.py` | Writes the JSON, CSV and HTML reports, prints the per-tool table, and provides the command line |
| Core | `groundtruth.py`, `sample.py` | Support for the experiments: comparing with known vulnerabilities (E2) and checking false positives |
| Plug-ins | `plugins/*.py` | One small file per scanner |
| Config | `config.yaml`, `config-juiceshop.yaml`, `config-dvwa.yaml`, `config-cv.yaml`, `config-self.yaml`, `config-zap.yaml` | Which scanners run, and with which options, for each target |
| Config | `config-juiceshop-hadolint.yaml`, `config-cv-gitleaks.yaml` | One-scanner re-runs, made after the Hadolint and gitleaks fixes |
| Tests | `tests/`, `tests/data/` | Automatic tests, using real sample output from each tool |
| Experiments | `known/` | The answer keys (written before I compared anything) and my false-positive labels |
| Own project | `examples/cv-project/` | The Spark resume-clustering script that was scanned as my own project |
| Design | `docs/ADR-001..003` | Short notes on why I designed it this way |
| Results | `docs/results/`, `docs/results-e4.md` | The result files and the timing table |
| Automation | `.github/workflows/securedev.yml` | Runs the tests and a scan on every push (GitHub Actions) |
| Settings | `pytest.ini`, `.gitleaks.toml`, `.gitignore` | Small settings for the tests, for gitleaks, and for which files git ignores |

Folders you may see on your own computer that are **not** part of the project (they are not in
this repository): `.venv/` (installed Python libraries), `.pytest_cache/` and `__pycache__/`
(temporary files made by Python), `results/` (local scan output; the results used in the report
are copied to `docs/results/`) and `samples/` (downloaded copies of Juice Shop, DVWA and other
targets to scan, each with its own README).

## How to run it

You need Python 3 and Docker Desktop (running). Each scanner runs inside a Docker image with a
fixed version, so you don't have to install the scanners yourself.

1. Create and activate a Python environment, and install what the project needs:

        python -m venv .venv
        .venv\Scripts\Activate.ps1
        pip install pydantic pyyaml jinja2 pytest     # check this against .github/workflows/securedev.yml

2. Check that the tests pass:

        python -m pytest

3. Scan a folder:

        python -m core.cli <folder to scan> --config config.yaml --out results\scan.json

   For example, the CV project: `python -m core.cli examples\cv-project --config config-cv.yaml --out results\cv.json`

   This prints the number of findings (after and before removing duplicates), the time each scanner took, a summary table, and the gate result. It also writes JSON, CSV and HTML reports next to the `--out` name. Add `--truth <answer key>` to compare the findings with known vulnerabilities.

## Experiments

I measured the platform on three targets: Juice Shop and DVWA (two practice apps that contain
vulnerabilities on purpose) and my own project from my Big Data course: a small Python script that clusters resumes with Spark. As an extra check, SECUREDEV also scanned its own code.

| ID | What I did | Main result | Where to find it |
|---|---|---|---|
| E1 | Ran all scanners and counted findings per tool | Juice Shop: 264 findings. DVWA: 49. Own project (CV script): 0. SECUREDEV's own code: 1 | `docs/results/` |
| E2 | Compared the findings with the known vulnerabilities, and checked 10 findings per tool by hand for false positives | Known weak spots found: Juice Shop 5 of 9 (same file; 3 of 9 at the exact line), DVWA 5 of 13. Precision on the hand-checked findings: Gitleaks 0.50, Semgrep 0.89, Hadolint, Trivy and ZAP 1.0 | `known/`, `docs/results/*.truth.json` |
| E3 | Counted findings before and after removing duplicates | Juice Shop 265 to 264, DVWA 49 to 49, own project 0 to 0 | Printed on every scan |
| E4 | Timed each scanner and the whole pipeline (3 runs) | The full pipeline takes about 290 seconds on Juice Shop (median). Semgrep is the slowest (about 120 s) and Hadolint the fastest (about 1.4 s) | `docs/results-e4.md` |

Notes on the Juice Shop result files:

- The Juice Shop numbers in E1, E3 and E4 come from the first timed run, `docs/results/js-run1.json` (264 findings).
  `docs/results/juiceshop.json` is a separate full run with 263 findings: Trivy found 125 instead of 128
  and ZAP found 35 instead of 33. Gitleaks, Semgrep and Hadolint found exactly the same findings in both runs,
  so the E2 comparison with the answer key gives the same result with either file.
- These runs used Hadolint on the root Dockerfile only (11 findings). After the Hadolint fix it checks all
  three Juice Shop Dockerfiles and finds 16 (`docs/results/juiceshop-hadolint.json`).

What I scanned:

- Juice Shop v20.5.0
- DVWA commit `502ac150ce37c20ca6e04cab7c5ca959f315f2d0`
- My own project (the Spark resume-clustering script): `examples/cv-project/resume_clustering.py` in this repository, SHA-256 `8d0689240a8c56dc13021057fa97a6c0a9b952a85a87f5a691961d3574d88618` as stored on GitHub (the exact file that was scanned; the resume data it reads is not included). A Windows checkout converts the line endings to CRLF, which gives `cd84630db06502af8a769c53b987a994d11d0df77ef8d93a70d3d63ebbe8c2c2` for the same content
- SECUREDEV itself (extra self-scan), commit `2662b9ea69a2871f04faf023cf4ddf4b4489a925`

### Limits of the results

**Scanners**

- **ZAP** ran only in baseline mode: it does not log in and only reads server responses. I ran it on Juice Shop only. DVWA keeps its vulnerable pages behind a login and needs a database set up first, so an unauthenticated scan would only see the login page. My own project is not a web application, so there was nothing for ZAP to scan. ZAP also gave slightly different counts across runs (33 to 35 findings on Juice Shop), and most of its findings are missing headers or caching notes.
- **Semgrep** used the free rule sets and follows data inside one file only. It found 5 of the 13 in-scope DVWA modules and 3 of 7 in-scope Juice Shop code items. It also flagged DVWA's secure `impossible.php`, because it does not understand the input checks there.
- **Gitleaks** finds things that look like secrets. About half of what I checked on Juice Shop
  were fake or unusable values in test files.
- **Trivy** only reads dependency files and reports vulnerable versions, not whether they can be exploited. DVWA has one small dependency file (0 findings), and my own project has none.
- **Hadolint** is reliable for what it checks, but most findings are low-severity style warnings, and it needs a Dockerfile (my own project has none).

**Method**

- For the false-positive check I labelled 10 findings per tool by hand, all from the Juice Shop scan. I was the only reviewer and a few cases were judgement calls (marked `unsure`). The 95% ranges
  are wide.
- The answer keys are not complete, and the matching is lenient: a finding in the same file (or the same module folder in DVWA) counts as a detection. For example, Semgrep also found real
  SQL-injection-style code in DVWA modules that are not in my key.
- The duplicate removal uses the rule name as part of the key, so one line reported under two
  rule names is kept twice.
- Scanner images are pinned, but some rule sets and the Trivy database come from the internet,
  so results may change over time.
- The timing is from three runs on one laptop, and Semgrep got faster with each run (probably
  caching). The scanners run one after another.
- My own project is a small script with no dependency files, no Dockerfile and no web page. All scanners reported nothing, so it only shows that the platform passes a clean project. (The first gitleaks run did not actually scan this folder because it is not a git repository; after the fix, a gitleaks-only re-run also found 0 secrets: `docs/results/cv-gitleaks.json`.)

## Platform versus helper commands

All numbers in the experiments come from the platform itself (`python -m core.cli` and
`python -m core.sample`). I also used a few direct commands, like `curl` for checking headers
or running Trivy by hand, but only to check findings manually, never to produce results.