from core.sample import draw_sample, score


def make(tool, i):
    return {
        "tool": tool,
        "category": "code",
        "severity": "high",
        "rule": f"r{i}",
        "location": f"a{i}.ts",
        "cve": None,
        "fingerprint": f"{tool}{i}",
    }


def test_sample_is_repeatable_and_limited():
    findings = [make("semgrep", i) for i in range(20)] + [make("zap", i) for i in range(3)]
    a = draw_sample(findings, 5, 42)
    b = draw_sample(list(reversed(findings)), 5, 42)
    assert a == b
    assert sum(r["tool"] == "semgrep" for r in a) == 5
    assert sum(r["tool"] == "zap" for r in a) == 3


def test_score_counts_verdicts():
    rows = [
        {"tool": "x", "verdict": "real"},
        {"tool": "x", "verdict": "fp"},
        {"tool": "x", "verdict": "unsure"},
        {"tool": "x", "verdict": ""},
    ]
    r = score(rows)["x"]
    assert (r["real"], r["fp"], r["unsure"], r["unlabelled"]) == (1, 1, 1, 1)
    assert r["precision"] == 0.5
def test_smaller_sample_is_part_of_bigger_sample():
    findings = [make("semgrep", i) for i in range(30)]
    small = draw_sample(findings, 5, 42)
    big = draw_sample(findings, 10, 42)
    assert big[:5] == small


def test_no_judged_rows_gives_full_range():
    r = score([{"tool": "zap", "verdict": "unsure"}])["zap"]
    assert r["precision"] is None
    assert r["range95"] == [0.0, 1.0]
