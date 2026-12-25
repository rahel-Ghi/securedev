import argparse
import csv
import json
import math
import random
from collections import defaultdict
from pathlib import Path

FIELDS = ["tool", "category", "severity", "rule", "location", "cve", "verdict", "note"]


def draw_sample(findings: list[dict], n: int, seed: int) -> list[dict]:
    """Pick up to n findings per tool. Same input and seed give the same sample."""
    by_tool = defaultdict(list)
    for f in findings:
        by_tool[f["tool"]].append(f)
    rows = []
    for tool in sorted(by_tool):
        items = sorted(
            by_tool[tool],
            key=lambda f: (f["rule"], f["location"], f["fingerprint"]),
        )
        rng = random.Random(f"{seed}-{tool}")
        order = list(items)
        rng.shuffle(order)
        for f in order[:n]:
            rows.append(
                {
                    "tool": f["tool"],
                    "category": f["category"],
                    "severity": f["severity"],
                    "rule": f["rule"],
                    "location": f["location"],
                    "cve": f.get("cve") or "",
                    "verdict": "",
                    "note": "",
                }
            )
    return rows


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% range for a proportion k/n (honest about small samples)."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def score(rows: list[dict]) -> dict:
    per_tool: dict[str, dict] = {}
    for r in rows:
        verdict = (r.get("verdict") or "").strip().lower()
        t = per_tool.setdefault(
            r["tool"], {"real": 0, "fp": 0, "unsure": 0, "unlabelled": 0}
        )
        if verdict in ("real", "fp", "unsure"):
            t[verdict] += 1
        else:
            t["unlabelled"] += 1
    for t in per_tool.values():
        judged = t["real"] + t["fp"]
        t["precision"] = round(t["real"] / judged, 2) if judged else None
        low, high = wilson(t["real"], judged)
        t["range95"] = [round(low, 2), round(high, 2)]
    return per_tool


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="securedev-sample")
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draw")
    d.add_argument("report")
    d.add_argument("--n", type=int, default=10)
    d.add_argument("--seed", type=int, default=42)
    d.add_argument("--out", default="results/fp-sample.csv")
    s = sub.add_parser("score")
    s.add_argument("sample")
    args = p.parse_args(argv)

    if args.cmd == "draw":
        data = json.loads(Path(args.report).read_text(encoding="utf-8"))
        rows = draw_sample(data["findings"], args.n, args.seed)
        with open(args.out, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS, delimiter=";")
            w.writeheader()
            w.writerows(rows)
        print(f"{len(rows)} findings written to {args.out} (seed {args.seed})")
        return 0

    with open(args.sample, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(fh, delimiter=";"))
    for tool, t in sorted(score(rows).items()):
        print(
            f"{tool:<10} real {t['real']:>2}  false {t['fp']:>2}  "
            f"unsure {t['unsure']:>2}  unlabelled {t['unlabelled']:>2}  "
            f"precision {t['precision']}  95% range {t['range95'][0]}-{t['range95'][1]}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
