import subprocess
from types import SimpleNamespace

from core.config import load_config
from core.orchestrator import run_scan
from core.plugin import Scanner
from plugins.semgrep import SemgrepScanner


def write_config(tmp_path, scanners_yaml):
    path = tmp_path / "config.yaml"
    path.write_text(
        "scanners:\n"
        f"  {scanners_yaml}\n"
        "gate:\n"
        "  fail_on: {critical: 1, high: 5}\n"
        "  fail_on_secret: true\n",
        encoding="utf-8",
    )
    return load_config(str(path))


def semgrep_rules(monkeypatch, scanner):
    """Run the scanner with docker replaced by a fake; return the --config values."""
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return SimpleNamespace(returncode=0, stderr="", stdout="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    scanner.run("some/folder")
    cmd = captured["cmd"]
    return [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--config"]


def test_semgrep_defaults_to_python_rules(monkeypatch):
    assert semgrep_rules(monkeypatch, SemgrepScanner()) == ["p/python"]


def test_semgrep_uses_rules_from_options(monkeypatch):
    scanner = SemgrepScanner({"rules": ["p/javascript", "p/typescript"]})
    assert semgrep_rules(monkeypatch, scanner) == ["p/javascript", "p/typescript"]


def test_semgrep_accepts_a_single_rule_as_text(monkeypatch):
    scanner = SemgrepScanner({"rules": "p/javascript"})
    assert semgrep_rules(monkeypatch, scanner) == ["p/javascript"]


class Recorder(Scanner):
    name = "recorder"
    seen = {}

    def run(self, target):
        Recorder.seen["options"] = self.options
        return ""

    def parse(self, raw):
        return []


def test_orchestrator_passes_options_to_the_scanner(tmp_path):
    config = write_config(
        tmp_path, "recorder: {enabled: true, options: {rules: ['p/javascript']}}"
    )
    Recorder.seen.clear()
    run_scan("x", config, available={"recorder": Recorder})
    assert Recorder.seen["options"] == {"rules": ["p/javascript"]}


def test_options_for_unknown_scanner_is_empty(tmp_path):
    config = write_config(tmp_path, "recorder: {enabled: true}")
    assert config.options_for("recorder") == {}
    assert config.options_for("unknown") == {}
