from collections import Counter

from core.finding import Finding

SEVERITIES = ["critical", "high", "medium", "low", "info"]


def _severity(finding: Finding) -> str:
    value = getattr(finding.severity, "value", finding.severity)
    return str(value).lower()


def summarize(findings: list[Finding]) -> dict:
    """Count findings per tool (with severity split) and per category."""
    by_tool: dict[str, dict] = {}
    for f in findings:
        row = by_tool.setdefault(
            f.tool,
            {"category": f.category, "total": 0, **{s: 0 for s in SEVERITIES}},
        )
        row["total"] += 1
        sev = _severity(f)
        if sev in row:
            row[sev] += 1
    return {
        "total": len(findings),
        "by_tool": by_tool,
        "by_category": dict(Counter(f.category for f in findings)),
    }


def format_table(summary: dict) -> str:
    header = f"{'tool':<10}{'category':<12}{'total':>6}" + "".join(
        f"{s[:4]:>6}" for s in SEVERITIES
    )
    lines = [header]
    for tool, row in sorted(summary["by_tool"].items()):
        lines.append(
            f"{tool:<10}{row['category']:<12}{row['total']:>6}"
            + "".join(f"{row[s]:>6}" for s in SEVERITIES)
        )
    lines.append(f"{'all':<22}{summary['total']:>6}")
    return "\n".join(lines)
