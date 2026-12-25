from pathlib import Path

import yaml

from core.finding import Finding

TOOL_CATEGORY = {
    "gitleaks": "secret",
    "semgrep": "code",
    "trivy": "dependency",
    "hadolint": "dockerfile",
    "zap": "dynamic",
}


def load_truth(path: str) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _norm(text: str) -> str:
    return text.replace("\\", "/").lower()


def _line_of(location: str) -> int | None:
    """'lib/insecurity.ts:21' -> 21; a location without a line number -> None."""
    tail = location.rsplit(":", 1)[-1]
    return int(tail) if tail.isdigit() else None


def evaluate(findings: list[Finding], truth: dict) -> dict:
    """Match findings to the answer key.

    The pre-registered rule: a finding of the right class in the same file or
    folder counts as detected ("detected_by"). For key items that give a line,
    a stricter count is added: only findings at exactly that line ("exact_by").
    """
    items = []
    for it in truth["items"]:
        classes = it.get("classes") or []
        wanted = _norm(it["file"])
        skip = [_norm(x) for x in it.get("exclude") or []]
        matching = [
            f
            for f in findings
            if f.category in classes
            and wanted in _norm(f.location)
            and not any(s in _norm(f.location) for s in skip)
        ]
        line = it.get("line")
        items.append(
            {
                "id": it["id"],
                "file": it["file"],
                "line": line,
                "source": it["source"],
                "in_scope": bool(classes),
                "classes": classes,
                "detected_by": sorted({f.tool for f in matching}),
                # None means "not applicable": the key gives no line for this item
                "exact_by": None
                if line is None
                else sorted({f.tool for f in matching if _line_of(f.location) == line}),
            }
        )
    scope = [i for i in items if i["in_scope"]]
    with_line = [i for i in scope if i["exact_by"] is not None]
    per_tool = {}
    per_tool_exact = {}
    for tool, category in TOOL_CATEGORY.items():
        eligible = [i for i in scope if category in i["classes"]]
        if not eligible:
            continue
        per_tool[tool] = {
            "eligible": len(eligible),
            "detected": sum(1 for i in eligible if tool in i["detected_by"]),
            "missed": [i["id"] for i in eligible if tool not in i["detected_by"]],
        }
        if any(i["exact_by"] is not None for i in eligible):
            per_tool_exact[tool] = sum(
                1 for i in eligible if i["exact_by"] and tool in i["exact_by"]
            )
    return {
        "in_scope": len(scope),
        "out_of_scope": len(items) - len(scope),
        "detected_any": sum(1 for i in scope if i["detected_by"]),
        # None when the key lists no lines (for example DVWA, which lists folders)
        "detected_exact_any": sum(1 for i in with_line if i["exact_by"])
        if with_line
        else None,
        "items": items,
        "per_tool": per_tool,
        "per_tool_exact": per_tool_exact,
    }


def format_truth(result: dict) -> str:
    lines = [f"{'id':<22}{'file:line':<66}found by"]
    for i in result["items"]:
        if not i["in_scope"]:
            continue
        where = i["file"] if i["line"] is None else f"{i['file']}:{i['line']}"
        found = ", ".join(i["detected_by"]) or "MISSED"
        lines.append(f"{i['id']:<22}{where:<66}{found}")
    lines.append("")
    exact = result.get("per_tool_exact", {})
    for tool, r in result["per_tool"].items():
        line = f"{tool}: {r['detected']} of {r['eligible']} detected"
        if tool in exact:
            line += f" ({exact[tool]} at the exact line)"
        lines.append(line)
    any_exact = result.get("detected_exact_any")
    lines.append(
        f"any tool: {result['detected_any']} of {result['in_scope']} in-scope items"
        + (f" ({any_exact} at the exact line)" if any_exact is not None else "")
        + f"; {result['out_of_scope']} items out of scope"
    )
    return "\n".join(lines)


def main(argv=None) -> int:
    """Check a saved report against an answer key, without scanning again."""
    import argparse
    import json

    p = argparse.ArgumentParser(prog="securedev-truth")
    p.add_argument("report", help="a report.json written by the platform")
    p.add_argument("truth", help="an answer key, for example known/juice-shop-lines.yaml")
    args = p.parse_args(argv)

    data = json.loads(Path(args.report).read_text(encoding="utf-8"))
    findings = [Finding(**f) for f in data["findings"]]
    print(format_truth(evaluate(findings, load_truth(args.truth))))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
