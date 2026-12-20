import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path

SCANS_DIR = Path("data/scans")
MAX_HOSTS = 4096
RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})-(\d{1,3})$")


class TargetError(ValueError):
    pass


def validate_target(raw: str) -> str:
    target = (raw or "").strip()
    if not target:
        raise TargetError("IP 대역을 입력하세요.")

    match = RANGE_RE.match(target)
    if match:
        start, end = int(match.group(2)), int(match.group(3))
        if not (0 <= start <= 255 and 0 <= end <= 255 and start <= end):
            raise TargetError("옥텟 범위는 0~255 사이여야 하고 시작 <= 끝 이어야 합니다.")
        if end - start + 1 > MAX_HOSTS:
            raise TargetError(f"한 번에 스캔 가능한 호스트 수는 최대 {MAX_HOSTS}개입니다.")
        return target

    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError as e:
        raise TargetError(
            "IP 대역 형식이 올바르지 않습니다. 예: 10.13.55.0/24 또는 10.13.55.0-255"
        ) from e

    if network.num_addresses > MAX_HOSTS:
        raise TargetError(
            f"한 번에 스캔 가능한 호스트 수는 최대 {MAX_HOSTS}개입니다 (현재 {network.num_addresses}개)."
        )

    return target


def save_scan_json(target: str, mode: str, nmap_args: str, result: dict) -> Path:
    SCANS_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_target = re.sub(r"[^0-9A-Za-z]+", "_", target)
    path = SCANS_DIR / f"{ts}_{safe_target}.json"

    data = {"target": target, "mode": mode, "nmap_args": nmap_args, **result}
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return path


def hosts_missing_mac_vendor(hosts: list[dict]) -> bool:
    """스캔된 호스트가 있는데 전부 mac/vendor가 비어 있으면 권한 부족 가능성이 높다."""
    if not hosts:
        return False
    return not any(h.get("mac") or h.get("vendor") for h in hosts)
