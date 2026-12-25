from core.config import load_config
from core.finding import Finding, Severity
from core.orchestrator import run_scan
from core.plugin import Scanner


def make_finding(fingerprint: str) -> Finding:
    return Finding(
        tool="fake_a",
        rule="R1",
        category="code",
        severity=Severity.LOW,
        location="a.py:1",
        fingerprint=fingerprint,
    )


class FakeA(Scanner):
    name = "fake_a"

    def run(self, target):
        return "raw"

    def parse(self, raw):
        return [make_finding("f1"), make_finding("f2")]


class FakeBroken(Scanner):
    name = "fake_broken"

    def run(self, target):
        raise RuntimeError("boom")

    def parse(self, raw):
        return []


def make_config(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "scanners:\n"
        "  fake_a: {enabled: true}\n"
        "  fake_broken: {enabled: true}\n"
        "gate:\n"
        "  fail_on: {critical: 1, high: 5}\n"
        "  fail_on_secret: true\n",
        encoding="utf-8",
    )
    return load_config(str(path))


def run(tmp_path):
    available = {"fake_a": FakeA, "fake_broken": FakeBroken}
    return run_scan("target", make_config(tmp_path), available=available)


def stat_of(result, name):
    return next(s for s in result.stats if s.scanner == name)


def test_stats_count_findings_before_dedup(tmp_path):
    stat = stat_of(run(tmp_path), "fake_a")
    assert stat.findings == 2
    assert stat.ok is True


def test_failed_scanner_is_marked_not_ok(tmp_path):
    stat = stat_of(run(tmp_path), "fake_broken")
    assert stat.ok is False
    assert stat.findings == 0


def test_times_are_recorded(tmp_path):
    result = run(tmp_path)
    assert result.total_seconds >= 0
    assert all(s.seconds >= 0 for s in result.stats)
