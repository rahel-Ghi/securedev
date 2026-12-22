import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

from core.finding import Finding, Severity
from core.plugin import Scanner
from core.plugin import ScannerError

IMAGE = "ghcr.io/zaproxy/zaproxy:2.17.1"

# ZAP "riskcode": 3 = high, 2 = medium, 1 = low, 0 = informational
SEVERITY_MAP = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFO,
}


class ZapScanner(Scanner):
    name = "zap"

    def run(self, target: str, timeout: int = 900) -> str:
        # ZAP scans a running web application, not a folder
        if not target.startswith(("http://", "https://")):
            return "{}"

        network = os.environ.get("SECUREDEV_ZAP_NETWORK", "securedev-net")
        with tempfile.TemporaryDirectory() as out_dir:
            cmd = [
                "docker", "run", "--rm",
                "--network", network,
                "-v", f"{out_dir}:/zap/wrk",
                IMAGE, "zap-baseline.py",
                "-t", target,
                "-J", "zap.json",
                "-m", "1",
                "-I",
            ]
            try:
                result = subprocess.run(
                    cmd, capture_output=True, text=True,
                    encoding="utf-8", errors="replace", timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                raise ScannerError(f"zap timed out after {timeout}s")
            except FileNotFoundError:
                raise ScannerError("docker command not found")

            # ZAP exit codes: 0 ok, 1 failures, 2 warnings, 3 error
            if result.returncode not in (0, 1, 2):
                raise ScannerError(
                    f"zap failed (exit {result.returncode}): "
                    f"{result.stderr.strip()[-300:]}"
                )

            report = Path(out_dir) / "zap.json"
            if not report.exists():
                raise ScannerError("zap produced no report (target not reachable?)")
            return report.read_text(encoding="utf-8")

    def parse(self, raw: str) -> list[Finding]:
        if not raw.strip():
            return []
        findings = []
        for site in json.loads(raw).get("site") or []:
            for alert in site.get("alerts") or []:
                rule = alert["alertRef"]
                severity = SEVERITY_MAP.get(str(alert.get("riskcode")), Severity.INFO)
                for instance in alert.get("instances") or []:
                    location = instance["uri"]
                    if instance.get("param"):
                        location += f" [{instance['param']}]"
                    key = f"dynamic|{location}|{rule}"
                    findings.append(
                        Finding(
                            tool=self.name,
                            rule=rule,
                            category="dynamic",
                            severity=severity,
                            location=location,
                            fingerprint=hashlib.sha256(key.encode()).hexdigest()[:16],
                        )
                    )
        return findings