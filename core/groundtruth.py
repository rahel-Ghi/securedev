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


def evaluate(findings: list[Finding], truth: dict) -> dict:
    items = []
    for it in truth["items"]:
        classes = it.get("classes") or []
        wanted = _norm(it["file"])
        skip = [_norm(x) for x in it.get("exclude") or []]
        tools = sorted(
            {
                f.tool
                for f in findings
                if f.category in classes
                and wanted in _norm(f.location)
                and not any(s in _norm(f.location) for s in skip)
            }
        )
        items.append(
            {
                "id": it["id"],
                "file": it["file"],
                "line": it.get("line"),
                "source": it["source"],
                "in_scope": bool(classes),
                "classes": classes,
                "detected_by": tools,
            }
        )
    scope = [i for i in items if i["in_scope"]]
    per_tool = {}
    for tool, category in TOOL_CATEGORY.items():
        eligible = [i for i in scope if category in i["classes"]]
        if not eligible:
            continue
        per_tool[tool] = {
            "eligible": len(eligible),
            "detected": sum(1 for i in eligible if tool in i["detected_by"]),
            "missed": [i["id"] for i in eligible if tool not in i["detected_by"]],
        }
    return {
        "in_scope": len(scope),
        "out_of_scope": len(items) - len(scope),
        "detected_any": sum(1 for i in scope if i["detected_by"]),
        "items": items,
        "per_tool": per_tool,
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
    for tool, r in result["per_tool"].items():
        lines.append(f"{tool}: {r['detected']} of {r['eligible']} detected")
    lines.append(
        f"any tool: {result['detected_any']} of {result['in_scope']} in-scope items; "
        f"{result['out_of_scope']} items out of scope"
    )
    return "\n".join(lines)