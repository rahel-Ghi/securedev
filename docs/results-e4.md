# E4: scan time per tool and for the full pipeline

Target: OWASP Juice Shop v20.5.0, config `config-juiceshop.yaml`, three consecutive runs
(laptop on charger, nothing else running). All times in seconds, as printed by the platform.
Source files: `docs/results/js-run1.json`, `js-run2.json`, `js-run3.json`.

| Tool | Run 1 | Run 2 | Run 3 | Median | Range | Share of total (median) |
|---|---|---|---|---|---|---|
| gitleaks | 16.00 | 16.28 | 15.94 | 16.00 | 15.94-16.28 | 5.5% |
| trivy | 81.71 | 83.38 | 69.88 | 81.71 | 69.88-83.38 | 28.2% |
| semgrep | 145.48 | 119.54 | 104.62 | 119.54 | 104.62-145.48 | 41.3% |
| hadolint | 1.42 | 1.34 | 1.45 | 1.42 | 1.34-1.45 | 0.5% |
| zap | 71.74 | 69.09 | 70.03 | 70.03 | 69.09-71.74 | 24.2% |
| **Full pipeline** | 316.37 | 289.64 | 261.92 | **289.64** | 261.92-316.37 | |

The scanners run one after another, so the total is the sum of the tools.

## Time versus coverage (median time, findings after deduplication)

| Tool | Median time | Findings | Seconds per finding |
|---|---|---|---|
| hadolint | 1.4 s | 11 | 0.13 |
| gitleaks | 16.0 s | 74 | 0.22 |
| trivy | 81.7 s | 128 | 0.64 |
| zap | 70.0 s | 33-35 | about 2 |
| semgrep | 119.5 s | 18 | 6.6 |

## Notes

- Semgrep time fell with each run (145, 120, 105 s), probably a warm-up effect (cached rules and images).
- Zap finding counts varied between runs (33, 34, 35); all other tools gave identical counts.
- E3 on this target: 265 findings before deduplication, 264 after (1 duplicate removed, a gitleaks finding).
- These timings were measured before two later fixes. Trivy now runs with `--scanners vuln`
  (it previously also searched for secrets, whose results were never used), so its time
  would now be lower. Hadolint now checks all three Juice Shop Dockerfiles instead of only
  the root one: 16 findings instead of 11, in 1.34 s (`docs/results/juiceshop-hadolint.json`).