import re
from datetime import datetime, timezone

import nmap

NBSTAT_NAME_RE = re.compile(r"NetBIOS name:\s*([^,\s]+)")


class ScanError(RuntimeError):
    pass


def _nbstat_hostname(host_data) -> str | None:
    for script in host_data.get("hostscript", []):
        if script.get("id") != "nbstat":
            continue
        match = NBSTAT_NAME_RE.search(script.get("output", ""))
        if match:
            return match.group(1)
    return None


def run_scan(targets: list[str], nmap_args: str) -> dict:
    """nmap을 실행해 대상 호스트 목록과 포트 정보를 수집한다.

    Returns:
        {"started_at", "finished_at", "hosts": [{"ip", "mac", "vendor", "hostname",
         "state", "os_guess", "os_accuracy", "ports": [...]}]}
    """
    try:
        scanner = nmap.PortScanner()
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
            hostname = _nbstat_hostname(host_data)

        os_guess = None
        os_accuracy = None
        osmatches = host_data.get("osmatch", [])
        if osmatches:
            os_guess = osmatches[0].get("name")
            os_accuracy = int(osmatches[0].get("accuracy", 0))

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
