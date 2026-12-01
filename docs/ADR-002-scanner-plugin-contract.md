# ADR-002: Scanner plug-in contract and common Finding model

- Status: Accepted
- Date: 2026-12-01
- Related: ADR-001 (microkernel architecture), ADR-003 (severity mapping, gate and risk weights)

## Context

SecureDev has to run several security tools: Gitleaks (secrets), Trivy
(vulnerable dependencies), Semgrep (insecure code) and Hadolint (Dockerfile
problems). Each tool is started in a different way, prints its results in a
different JSON format and uses its own severity names. We also want to be able
to add more tools later, such as ZAP, without rewriting the program (FR10).

## Decision

Every tool is a plug-in that implements one abstract class, `Scanner`
(`core/plugin.py`). A scanner has a `name` and two required methods:

- `run(target)` starts the tool in a pinned Docker image, with a timeout, and
  returns its raw output. If the tool cannot be run, or it fails, `run()`
  raises `ScannerError`.
- `parse(raw)` converts that raw output into a list of `Finding` objects.

All tools produce the same `Finding` model: tool, rule, category, severity,
location, cve, fingerprint and risk. The rest of the system (registry,
deduplication, risk score, quality gate and reports) works only with `Finding`
and does not know which tool produced it. The registry finds plug-ins in the
`plugins/` package automatically, and `config.yaml` chooses which of them are
enabled.

## Why

The alternative was one script that calls each tool directly and understands
every output format inside the core logic. Then every new tool would mean
editing the core, and a bug in one tool's parsing could break the others.

With a contract, the core stays small and stable. A class that does not
implement `run()` and `parse()` cannot even be created, because they are
abstract methods. The differences between tools stay inside each plug-in's own
file.

## Evidence

The Git history shows that the design works as intended. Each of these three
commits changed only `config.yaml`, one file in `plugins/`, a sample output
and a test. None of them changed a file in `core/`:

- `cbd7f01` Add Trivy scanner plug-in
- `92ada7b` Add Semgrep scanner plug-in
- `d7b17a9` Add Hadolint scanner plug-in

## Consequences

Good:

- Adding a new scanner is one plug-in file, one test and a few lines in
  `config.yaml`, with no change to the core.
- Each plug-in is tested alone, using a saved sample of the tool's output, so
  the parsing tests need neither Docker nor the network.
- The orchestrator catches an error from one scanner, records it as a failure
  and continues with the others, so one broken tool does not stop the scan.
- Pinned Docker image versions give the same results on a laptop and in CI.

Costs and known weaknesses:

- Every tool must fit the same `Finding` fields, so some tool-specific details
  are lost. For example, Trivy reports the fixed version of a vulnerable
  package, but `Finding` has no field for it.
- Each tool's severity names have to be mapped by hand (see ADR-003).
- A plug-in needs more code than a direct call to the tool.
- `ScannerError` is defined in `plugins/gitleaks.py` and imported by the other
  plug-ins, so they depend on one another. It should be moved to `core/`.
  This is not fixed yet.