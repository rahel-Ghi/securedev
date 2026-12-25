import csv
from collections import Counter
from pathlib import Path

from jinja2 import Environment

from core.orchestrator import RunResult
from core.summary import summarize

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

HTML_TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecureDev report</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 70rem;
         padding: 0 1rem; color: #1b1f24; background: #fff; }
  .gate { display: inline-block; padding: .4rem .9rem; border-radius: .4rem;
          font-weight: 700; color: #fff; }
  .gate.pass { background: #1a7f37; }
  .gate.fail { background: #cf222e; }
  table { border-collapse: collapse; width: 100%; margin-top: 1rem; }
  th, td { border-bottom: 1px solid #d0d7de; padding: .45rem .6rem; text-align: left; }
  th { background: #f6f8fa; }
  .sev-critical, .sev-high { font-weight: 700; color: #cf222e; }
  .sev-medium { color: #9a6700; }
  .muted { color: #57606a; }
  @media (prefers-color-scheme: dark) {
    body { background: #0d1117; color: #e6edf3; }
    th { background: #161b22; }
    th, td { border-color: #30363d; }
    .muted { color: #8b949e; }
  }
</style>
</head>
<body>
<h1>SecureDev report</h1>
<p class="muted">Target: {{ target }}</p>

<p><span class="gate {{ 'pass' if result.gate.passed else 'fail' }}">
  Gate: {{ 'PASSED' if result.gate.passed else 'FAILED' }}</span></p>
{% if result.gate.reasons %}
<ul>{% for r in result.gate.reasons %}<li>{{ r }}</li>{% endfor %}</ul>
{% endif %}

<p>
  Findings: <strong>{{ result.findings|length }}</strong> &middot;
  duplicates removed: {{ result.duplicates_removed }} &middot;
  scanner failures: {{ result.failures|length }}
</p>
<p class="muted">
  {% for s in order %}{{ s }}: {{ counts.get(s, 0) }}{% if not loop.last %} &middot; {% endif %}{% endfor %}
</p>
<h2>Summary per tool</h2>
<table>
  <tr><th>Tool</th><th>Category</th><th>Total</th>{% for s in order %}<th>{{ s }}</th>{% endfor %}</tr>
  {% for tool, row in summary.by_tool|dictsort %}
  <tr><td>{{ tool }}</td><td>{{ row.category }}</td><td>{{ row.total }}</td>{% for s in order %}<td>{{ row[s] }}</td>{% endfor %}</tr>
  {% endfor %}
</table>
{% if result.failures %}
<h2>Scanner failures</h2>
<ul>{% for f in result.failures %}<li><strong>{{ f.scanner }}</strong>: {{ f.error }}</li>{% endfor %}</ul>
{% endif %}

<h2>Findings (highest risk first)</h2>
{% if result.findings %}
<table>
  <tr><th>Risk</th><th>Severity</th><th>Category</th><th>Tool</th><th>Rule</th><th>Location</th><th>CVE</th></tr>
  {% for f in result.findings %}
  <tr>
    <td>{{ f.risk }}</td>
    <td class="sev-{{ f.severity.value }}">{{ f.severity.value }}</td>
    <td>{{ f.category }}</td>
    <td>{{ f.tool }}</td>
    <td>{{ f.rule }}</td>
    <td>{{ f.location }}</td>
    <td>{{ f.cve or '' }}</td>
  </tr>
  {% endfor %}
</table>
{% else %}
<p>No findings.</p>
{% endif %}
</body>
</html>
"""


def write_csv(result: RunResult, path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["risk", "severity", "category", "tool", "rule", "location", "cve"])
        for f in result.findings:
            w.writerow(
                [f.risk, f.severity.value, f.category, f.tool, f.rule, f.location, f.cve or ""]
            )


def write_html(result: RunResult, path: Path, target: str = "") -> None:
    env = Environment(autoescape=True)  # escapes text from scanned code
    page = env.from_string(HTML_TEMPLATE).render(
        result=result,
        target=target,
        order=SEVERITY_ORDER,
        counts=Counter(f.severity.value for f in result.findings),
        summary=summarize(result.findings),
    )
    Path(path).write_text(page, encoding="utf-8")
