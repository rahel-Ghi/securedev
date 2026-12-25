from core.finding import Finding
from core.summary import summarize


def make(tool, category, severity):
    return Finding(
        tool=tool,
        rule="r",
        category=category,
        severity=severity,
        location="loc",
        cve=None,
        fingerprint="fp",
    )


def test_summary_counts_per_tool_and_category():
    findings = [
        make("trivy", "dependency", "critical"),
        make("trivy", "dependency", "high"),
        make("gitleaks", "secret", "high"),
    ]
    s = summarize(findings)
    assert s["total"] == 3
    assert s["by_tool"]["trivy"]["total"] == 2
    assert s["by_tool"]["trivy"]["critical"] == 1
    assert s["by_category"] == {"dependency": 2, "secret": 1}
