from core.config import load_config
from core.orchestrator import run_scan
from core.plugin import Scanner

calls = {}


class RecorderA(Scanner):
    name = "rec_a"

    def run(self, target):
        calls["rec_a"] = target
        return ""

    def parse(self, raw):
        return []


class RecorderB(Scanner):
    name = "rec_b"

    def run(self, target):
        calls["rec_b"] = target
        return ""

    def parse(self, raw):
        return []


def make_config(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "scanners:\n"
        "  rec_a: {enabled: true}\n"
        "  rec_b: {enabled: true, target: 'http://app:3000'}\n"
        "gate:\n"
        "  fail_on: {critical: 1, high: 5}\n"
        "  fail_on_secret: true\n",
        encoding="utf-8",
    )
    return load_config(str(path))


def test_scanner_without_target_uses_command_line_target(tmp_path):
    calls.clear()
    available = {"rec_a": RecorderA, "rec_b": RecorderB}
    run_scan("samples/app", make_config(tmp_path), available=available)
    assert calls["rec_a"] == "samples/app"


def test_scanner_with_target_uses_its_own(tmp_path):
    calls.clear()
    available = {"rec_a": RecorderA, "rec_b": RecorderB}
    run_scan("samples/app", make_config(tmp_path), available=available)
    assert calls["rec_b"] == "http://app:3000"


def test_target_for_falls_back_to_default(tmp_path):
    config = make_config(tmp_path)
    assert config.target_for("rec_a", "x") == "x"
    assert config.target_for("unknown", "x") == "x"
    assert config.target_for("rec_b", "x") == "http://app:3000"
