import csv

from core.cli import main
from core.finding import Finding, Severity
from core.gate import GateResult
from core.orchestrator import RunResult
from core.report import write_csv, write_html


def make_result(location="a.py:1", passed=False):
    f = Finding(
        tool="gitleaks", rule="aws-access-token", category="secret",
        severity=Severity.HIGH, location=location, fingerprint="f", risk=10.5,
    )
    gate = GateResult(passed=passed, reasons=[] if passed else ["secret detected"])
    return RunResult(findings=[f], failures=[], gate=gate)


def test_csv_has_header_and_one_row(tmp_path):
    path = tmp_path / "r.csv"
    write_csv(make_result(), path)
    rows = list(csv.reader(open(path, encoding="utf-8")))
    assert rows[0][:3] == ["risk", "severity", "category"]
    assert rows[1][4] == "aws-access-token"
    assert len(rows) == 2


def test_html_shows_gate_decision_and_finding(tmp_path):
    path = tmp_path / "r.html"
    write_html(make_result(), path, "my-target")
    page = path.read_text(encoding="utf-8")
    assert "Gate: FAILED" in page
    assert "secret detected" in page
    assert "aws-access-token" in page


def test_html_escapes_untrusted_text(tmp_path):
    path = tmp_path / "r.html"
    write_html(make_result(location="<script>alert(1)</script>"), path)
    page = path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


def test_cli_writes_json_csv_and_html(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("scanners:\n  gitleaks: {enabled: false}\n")
    out = tmp_path / "report.json"
    assert main([str(tmp_path), "--config", str(cfg), "--out", str(out)]) == 0
    assert out.exists()
    assert out.with_suffix(".csv").exists()
    assert out.with_suffix(".html").exists()
