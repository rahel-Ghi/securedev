import time

from pydantic import BaseModel

from core.config import Config
from core.dedup import deduplicate
from core.finding import Finding
from core.gate import GateResult, evaluate
from core.registry import discover
from core.risk import rank


class ScanFailure(BaseModel):
    scanner: str
    error: str


class ScannerStat(BaseModel):
    scanner: str
    findings: int = 0        # number of findings before deduplication
    seconds: float = 0.0     # time taken by this scanner
    ok: bool = True


class RunResult(BaseModel):
    findings: list[Finding]
    failures: list[ScanFailure]
    gate: GateResult
    duplicates_removed: int = 0
    stats: list[ScannerStat] = []
    total_seconds: float = 0.0


def run_scan(target: str, config: Config, available=None) -> RunResult:
    started = time.perf_counter()
    available = available if available is not None else discover()
    findings: list[Finding] = []
    failures: list[ScanFailure] = []
    stats: list[ScannerStat] = []

    for name in config.enabled_scanners():
        cls = available.get(name)
        if cls is None:
            failures.append(ScanFailure(scanner=name, error="no such plug-in"))
            stats.append(ScannerStat(scanner=name, ok=False))
            continue
        scanner_started = time.perf_counter()
        try:
            scanner = cls(config.options_for(name))
            found = scanner.parse(scanner.run(config.target_for(name, target)))
            findings.extend(found)
            stats.append(
                ScannerStat(
                    scanner=name,
                    findings=len(found),
                    seconds=round(time.perf_counter() - scanner_started, 2),
                )
            )
        except Exception as exc:  # one failing scanner must not stop the run
            failures.append(ScanFailure(scanner=name, error=str(exc)))
            stats.append(
                ScannerStat(
                    scanner=name,
                    seconds=round(time.perf_counter() - scanner_started, 2),
                    ok=False,
                )
            )

    findings, removed = deduplicate(findings)
    findings = rank(findings)

    gate = evaluate(findings, config.gate.fail_on, config.gate.fail_on_secret)
    return RunResult(
        findings=findings,
        failures=failures,
        gate=gate,
        duplicates_removed=removed,
        stats=stats,
        total_seconds=round(time.perf_counter() - started, 2),
    )
