from core.finding import Finding, Severity

SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10,
    Severity.HIGH: 7,
    Severity.MEDIUM: 4,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

CATEGORY_WEIGHT = {
    "secret": 1.7,      # a leaked key can be used by an attacker immediately, with no extra steps
    "dependency": 1.4,  # known vulnerabilities in libraries have public, documented exploits
    "dynamic": 1.3,     # found by attacking the running app, so it is reachable from outside
    "image": 1.3,       # flaws in the container image ship to production with the app
    "code": 1.2,        # real flaws in our own code, but exploitability depends on context
    "dockerfile": 0.8,  # best-practice hints, not directly exploitable on their own
}


def score(finding: Finding) -> float:
    """risk = severity weight x category weight (unknown category counts as 1.0)"""
    return round(
        SEVERITY_WEIGHT[finding.severity] * CATEGORY_WEIGHT.get(finding.category, 1.0),
        1,
    )


def rank(findings: list[Finding]) -> list[Finding]:
    """Return copies of the findings with their risk set, highest risk first."""
    scored = [f.model_copy(update={"risk": score(f)}) for f in findings]
    return sorted(scored, key=lambda f: f.risk, reverse=True)