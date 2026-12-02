from pathlib import Path

import yaml
from pydantic import BaseModel


class ScannerConfig(BaseModel):
    enabled: bool = True
    # If set, this scanner uses it instead of the target given on the command line
    target: str | None = None


class GateConfig(BaseModel):
    fail_on: dict[str, int] = {"critical": 1, "high": 5}
    fail_on_secret: bool = True


class Config(BaseModel):
    scanners: dict[str, ScannerConfig] = {}
    gate: GateConfig = GateConfig()

    def enabled_scanners(self) -> list[str]:
        return [name for name, cfg in self.scanners.items() if cfg.enabled]

    def target_for(self, name: str, default: str) -> str:
        cfg = self.scanners.get(name)
        return cfg.target if cfg and cfg.target else default


def load_config(path: str | Path) -> Config:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return Config(**data)