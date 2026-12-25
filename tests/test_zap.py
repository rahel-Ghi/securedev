import json
from pathlib import Path

from core.finding import Severity
from plugins.zap import ZapScanner

SAMPLE = Path(__file__).parent / "data" / "zap_sample.json"


def load():
    return ZapScanner().parse(SAMPLE.read_text(encoding="utf-8"))


def test_one_finding_per_instance():
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    expected = sum(
        len(alert["instances"])
        for site in data["site"]
        for alert in site["alerts"]
    )
    assert len(load()) == expected


def test_findings_are_dynamic():
    assert all(f.category == "dynamic" and f.tool == "zap" for f in load())


def test_risk_codes_are_mapped():
    by_rule = {f.rule: f.severity for f in load()}
    assert by_rule["10038-1"] == Severity.MEDIUM
    assert by_rule["90004-2"] == Severity.LOW
    assert by_rule["10109"] == Severity.INFO


def test_alerts_with_same_plugin_id_stay_separate():
    rules = {f.rule for f in load()}
    assert "90004-2" in rules and "90004-3" in rules


def test_empty_report_gives_no_findings():
    assert ZapScanner().parse("") == []
    assert ZapScanner().parse("{}") == []


def test_folder_target_is_skipped():
    assert ZapScanner().run("samples/docker-app") == "{}"
