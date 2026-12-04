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