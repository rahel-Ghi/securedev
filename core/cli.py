import argparse
import json
import sys
from pathlib import Path
from core.groundtruth import evaluate, format_truth, load_truth

from core.config import load_config
from core.orchestrator import run_scan
from core.report import write_csv, write_html
from core.summary import format_table, summarize


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="securedev")
    p.add_argument("target")
    p.add_argument("--config", default="config.yaml")
    p.add_argument("--out", default="results/report.json")
    p.add_argument("--truth", default=None)
    args = p.parse_args(argv)

    result = run_scan(args.target, load_config(args.config))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
    write_csv(result, out.with_suffix(".csv"))
    write_html(result, out.with_suffix(".html"), args.target)

    summary = summarize(result.findings)
    out.with_suffix(".summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )

    print(
        f"findings: {len(result.findings)} after deduplication "
         f"({len(result.findings) + result.duplicates_removed} before), "
        f"duplicates removed: {result.duplicates_removed}, "
        f"failures: {len(result.failures)}"
    )
    print("scanners:")
    for s in result.stats:
        state = "ok" if s.ok else "FAILED"
        print(f"  {s.scanner:<10} {s.findings:>4} findings  {s.seconds:>7.2f}s  {state}")
    print(f"total time: {result.total_seconds}s")
    print("summary (after deduplication):")
    print(format_table(summary))
    if args.truth:
        truth_result = evaluate(result.findings, load_truth(args.truth))
        print("known vulnerabilities (ground truth):")
        print(format_truth(truth_result))
        out.with_suffix(".truth.json").write_text(
            json.dumps(truth_result, indent=2), encoding="utf-8"
        )
    print("GATE:", "PASSED" if result.gate.passed else "FAILED")
    for reason in result.gate.reasons:
        print(" -", reason)
    print(f"reports: {out.parent}/ (json, csv, html)")
    return 0 if result.gate.passed else 1


if __name__ == "__main__":
    sys.exit(main())