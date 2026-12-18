import re
from datetime import datetime, timezone

import nmap

from .paths import app_dir

NBSTAT_NAME_RE = re.compile(r"NetBIOS name:\s*([^,\s]+)")
SMB_COMPUTER_NAME_RE = re.compile(r"Computer name:\s*(.+)")
SMB_OS_RE = re.compile(r"^OS:\s*(.+)", re.MULTILINE)
HEX_ESCAPE_RUN_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+")
HEX_BYTE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")


def _decode_nmap_hex_escapes(text: str) -> str:
    """NetBIOS 이름은 유니코드가 아닌 로컬 코드페이지(예: 한글 CP949)로 전송되는 경우가
    많아, nmap이 유효한 UTF-8이 아닌 바이트를 '\\xHH' 리터럴로 이스케이프해 내보낸다.
    해당 바이트열을 복원해 cp949로 재해석한다."""

    def repl(match: re.Match) -> str:
        raw = bytes(int(b, 16) for b in HEX_BYTE_RE.findall(match.group(0)))
        try:
            return raw.decode("cp949")
        except UnicodeDecodeError:
            return raw.decode("utf-8", errors="replace")

    return HEX_ESCAPE_RUN_RE.sub(repl, text).replace("\x00", "").strip()


def _hostscript_output(host_data, script_id: str) -> str | None:
    for script in host_data.get("hostscript", []):
        if script.get("id") == script_id:
            return script.get("output", "")
    return None


def _nbstat_hostname(host_data) -> str | None:
    output = _hostscript_output(host_data, "nbstat")
    if not output:
        return None
    match = NBSTAT_NAME_RE.search(output)
    return _decode_nmap_hex_escapes(match.group(1)) if match else None


def _smb_hostname(host_data) -> str | None:
    output = _hostscript_output(host_data, "smb-os-discovery")
    if not output:
        return None
    match = SMB_COMPUTER_NAME_RE.search(output)
    return _decode_nmap_hex_escapes(match.group(1)) if match else None


def _smb_os(host_data) -> str | None:
    output = _hostscript_output(host_data, "smb-os-discovery")
    if not output:
        return None
    match = SMB_OS_RE.search(output)
    return match.group(1).strip() if match else None


class ScanError(RuntimeError):
    pass


def find_bundled_nmap() -> str | None:
    """배포판에 함께 들어있는 휴대용 nmap.exe를 찾는다 (없으면 None, 시스템 PATH로 대체)."""
    candidate = app_dir() / "nmap" / "nmap.exe"
    return str(candidate) if candidate.is_file() else None


def run_scan(targets: list[str], nmap_args: str, nmap_path: str | None = None) -> dict:
    """nmap을 실행해 대상 호스트 목록과 포트 정보를 수집한다.

    nmap_path가 주어지면 해당 경로의 nmap을 우선 사용하고(배포판에 번들된 휴대용
    nmap), 없으면 시스템 PATH에서 찾는다.

    Returns:
        {"started_at", "finished_at", "hosts": [{"ip", "mac", "vendor", "hostname",
         "state", "os_guess", "os_accuracy", "ports": [...]}]}
    """
    search_path = (nmap_path, "nmap") if nmap_path else ("nmap",)
    try:
        scanner = nmap.PortScanner(nmap_search_path=search_path)
        started_at = datetime.now(timezone.utc).isoformat()
        scanner.scan(hosts=" ".join(targets), arguments=nmap_args)
    except nmap.PortScannerError as e:
        raise ScanError(f"nmap 실행 실패 (nmap이 설치되어 PATH에 등록되어 있는지 확인하세요): {e}") from e

    finished_at = datetime.now(timezone.utc).isoformat()

    hosts = []
    for ip in scanner.all_hosts():
        host_data = scanner[ip]
        addresses = host_data.get("addresses", {})
        mac = addresses.get("mac")
        vendor = host_data.get("vendor", {}).get(mac) if mac else None
        hostnames = host_data.get("hostnames", [])
        hostname = hostnames[0]["name"] if hostnames and hostnames[0].get("name") else None
        if not hostname:
            hostname = _smb_hostname(host_data)
        if not hostname:
            hostname = _nbstat_hostname(host_data)

        os_guess = None
        os_accuracy = None
        osmatches = host_data.get("osmatch", [])
        if osmatches:
            os_guess = osmatches[0].get("name")
            os_accuracy = int(osmatches[0].get("accuracy", 0))
        else:
            os_guess = _smb_os(host_data)

        ports = []
        for proto in host_data.all_protocols() if hasattr(host_data, "all_protocols") else []:
            for port, port_info in host_data[proto].items():
                ports.append(
                    {
                        "protocol": proto,
                        "port": int(port),
                        "state": port_info.get("state"),
                        "service": port_info.get("name"),
                        "product": port_info.get("product"),
                        "version": port_info.get("version"),
                    }
                )

        hosts.append(
            {
                "ip": ip,
                "mac": mac,
                "vendor": vendor,
                "hostname": hostname,
                "state": host_data.state(),
                "os_guess": os_guess,
                "os_accuracy": os_accuracy,
                "ports": ports,
            }
        )

    return {"started_at": started_at, "finished_at": finished_at, "hosts": hosts}
