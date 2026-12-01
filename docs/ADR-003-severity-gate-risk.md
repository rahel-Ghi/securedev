# ADR-003: Severity mapping, quality gate and risk score

- Status: Accepted
- Date: 2026-12-01
- Related: ADR-001 (microkernel architecture), ADR-002 (scanner plug-in contract)

## Context

The scanners report problems in different ways. Trivy uses CRITICAL to LOW
and UNKNOWN, Semgrep uses ERROR, WARNING and INFO, Hadolint uses error,
warning, info and style, and Gitleaks has no severity at all. To compare
findings and decide whether a build may continue, SecureDev needs three
things:

1. one common severity scale,
2. a rule that decides pass or fail (the quality gate),
3. a way to order findings so developers see the most important ones first.

## Decision

### 1. Severity mapping

Every plug-in maps its tool's levels to the five levels of the `Severity`
enum: critical, high, medium, low and info. The mapping is a `SEVERITY_MAP`
inside each plug-in, so the core never sees tool-specific names.

| Tool | Tool level | SecureDev severity |
|---|---|---|
| Trivy | CRITICAL / HIGH / MEDIUM / LOW | critical / high / medium / low |
| Trivy | UNKNOWN | info |
| Semgrep | ERROR | high |
| Semgrep | WARNING | medium |
| Semgrep | INFO | low |
| Hadolint | error | high |
| Hadolint | warning | medium |
| Hadolint | info | low |
| Hadolint | style | info |
| ZAP | riskcode 3 / 2 / 1 / 0 | high / medium / low / info |
| Gitleaks | (no levels) | high, with category "secret" |

ZAP reports one entry per kind of problem, with a list of URLs where it was
found. The ZAP plug-in creates one Finding per URL, so the location says where
the problem is. ZAP's `pluginid` is not unique (for example 90004 is used by
two different alerts, the two 90004 rows stay separate (90004-2 and 90004-3) ), so the plug-in uses `alertRef` as the rule.

Trivy's UNKNOWN is mapped to info, so a finding without a rating never
blocks a build. Gitleaks does not rate its findings, so every leak is treated
as high and gets the category "secret".

### 2. Quality gate

The gate (`core/gate.py`) fails the build if at least one of these is true:

- there is at least 1 critical finding,
- there are at least 5 high findings,
- there is at least 1 secret (`fail_on_secret: true`).

The limits are read from `config.yaml` (FR9), so they can be changed without
touching the code:

    gate:
      fail_on: {critical: 1, high: 5}
      fail_on_secret: true

In the orchestrator the order is: run the scanners, deduplicate the findings,
rank them, then evaluate the gate. The gate therefore counts each problem
once, even if two tools report it.

The gate uses finding counts and not the risk score. A count is easy to
explain: a developer can see exactly why a build failed. Medium, low and info
findings never fail the build, but they are still reported, so the team can
track them.

### 3. Risk score

    risk = severity weight x category weight

- Severity weights: critical 10, high 7, medium 4, low 1, info 0.
- Category weights: secret 1.7, dependency 1.4, dynamic 1.3, image 1.3,
  code 1.2, dockerfile 0.8. A category that is not in the table gets 1.0.

The category order follows how directly a finding can be abused. A leaked
secret can be used immediately, and removing it from the code does not undo
the leak. A known vulnerable dependency often has a public exploit. A
Dockerfile problem is usually a hardening issue that makes other attacks
easier but is rarely a hole on its own.

Example: a "high" finding from Hadolint scores 7 x 0.8 = 5.6, while a "high"
finding that is a leaked secret scores 7 x 1.7 = 11.9.

The score is only used to sort findings in the report, highest first. Because
the gate does not read it, changing a weight can never make a build pass or
fail.

## Why

- **One scale:** comparing, counting and sorting is only possible when all
  findings use the same levels.
- **Counts for the gate:** a gate that depends on a calculated score is harder
  to explain and easier to get wrong. Counts are predictable.
- **Secrets always fail:** a leaked credential is dangerous even if it is a
  single one, and deleting the file does not undo the leak.
- **Several highs needed:** one high-severity finding is often a false
  positive or a minor problem. Failing at 5 avoids blocking developers for
  every small issue, while still stopping a build that is clearly unsafe.
- **Findings are reported even when the build passes:** a developer who pushes
  vulnerable code without knowing it should still see it in the report, so it
  can be fixed later. For example, a Dockerfile with 9 Hadolint problems
  passes the gate but all 9 appear in the report.

## Consequences

Good:

- Changing the limits is a configuration change, not a code change.
- The report always shows the most important findings first.
- Each plug-in owns its mapping, so adding a tool does not change the core.

Costs and known weaknesses:

- The weights and the gate limits are initial estimates chosen for this
  project. They are not calibrated on real data and were not derived from a
  formula. The order of the categories is the part that can be justified; the
  exact numbers can be adjusted.
- The gate counts all categories the same. Five Hadolint "high" findings fail
  the build in the same way as five high vulnerable dependencies, even though
  their real danger is different. A per-category limit would be more precise.
- Mapping tool levels to our scale loses detail. For example, Hadolint
  "style" and Trivy "UNKNOWN" both become "info".
- Thresholds that are too strict make developers ignore the gate, and
  thresholds that are too loose let problems through. The right values depend
  on the project, so the experiments (E1-E4) should be used to check them.
  - The ZAP baseline scan is passive: it finds missing security headers and weak
  settings but does not attack the application. Finding problems like
  injection needs ZAP's active (full) scan. ZAP's results also vary a little
  between runs, because the crawl is limited to one minute.