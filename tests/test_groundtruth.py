from core.finding import Finding
from core.groundtruth import evaluate


def make(tool, category, location):
    return Finding(
        tool=tool,
        rule="r",
        category=category,
        severity="high",
        location=location,
        cve=None,
        fingerprint=tool + location,
    )


TRUTH = {
    "items": [
        {"id": "a", "file": "routes/login.ts", "line": 34, "source": "official", "classes": ["code"]},
        {"id": "b", "file": "routes/search.ts", "line": 23, "source": "official", "classes": ["code"]},
        {"id": "c", "file": "routes/chat.ts", "line": 185, "source": "official", "classes": []},
    ]
}


def test_detected_when_same_file_and_right_class():
    r = evaluate([make("semgrep", "code", "routes\\login.ts:34")], TRUTH)
    assert r["items"][0]["detected_by"] == ["semgrep"]
    assert r["items"][1]["detected_by"] == []
    assert r["per_tool"]["semgrep"] == {"eligible": 2, "detected": 1, "missed": ["b"]}
    assert r["out_of_scope"] == 1


def test_wrong_class_does_not_count():
    r = evaluate([make("gitleaks", "secret", "routes/login.ts")], TRUTH)
    assert r["detected_any"] == 0


def test_exact_line_is_counted_separately_from_same_file():
    findings = [
        make("semgrep", "code", "routes/login.ts:34"),   # right file, right line
        make("semgrep", "code", "routes/search.ts:99"),  # right file, wrong line
    ]
    r = evaluate(findings, TRUTH)
    assert r["detected_any"] == 2          # pre-registered same-file rule unchanged
    assert r["detected_exact_any"] == 1    # only login.ts:34 is at the listed line
    assert r["items"][1]["exact_by"] == []
    assert r["per_tool_exact"] == {"semgrep": 1}
    folders = {"items": [{"id": "d", "file": "vulnerabilities/sqli/",
                          "source": "official", "classes": ["code"]}]}
    assert evaluate(findings, folders)["detected_exact_any"] is None  # no lines: not applicable
