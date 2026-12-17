from pathlib import Path

import yaml


class ConfigError(RuntimeError):
    pass


def load_config(path: str) -> dict:
    config_path = Path(path)
    if not config_path.exists():
        raise ConfigError(f"설정 파일을 찾을 수 없습니다: {config_path}")

    with config_path.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    targets = data.get("scan", {}).get("targets")
    if not targets:
        raise ConfigError("scan.targets가 비어 있습니다. 스캔할 CIDR 대역을 명시하세요.")

    return data
