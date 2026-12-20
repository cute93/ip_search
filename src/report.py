import csv
import sqlite3

from . import db


def print_scan_report(conn: sqlite3.Connection, scan_id: int) -> None:
    hosts = db.get_hosts_for_scan(conn, scan_id)
    if not hosts:
        print(f"스캔 #{scan_id}: 발견된 호스트가 없습니다.")
        return

    print(f"스캔 #{scan_id} - 호스트 {len(hosts)}개 발견")
    print("-" * 80)
    for host in hosts:
        print(
            f"{host['ip']:<16} {host['state']:<8} mac={host['mac'] or '-':<17} "
            f"vendor={host['vendor'] or '-'} hostname={host['hostname'] or '-'} "
            f"os={host['os_guess'] or '-'}"
        )
        ports = db.get_ports_for_host(conn, host["id"])
        for port in ports:
            print(
                f"    {port['protocol']}/{port['port']:<6} {port['state']:<8} "
                f"{port['service'] or '-'} {port['product'] or ''} {port['version'] or ''}".rstrip()
            )


def export_csv(conn: sqlite3.Connection, scan_id: int, csv_path: str) -> None:
    hosts = db.get_hosts_for_scan(conn, scan_id)
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            ["ip", "state", "mac", "vendor", "hostname", "os_guess", "os_accuracy",
             "protocol", "port", "port_state", "service", "product", "version"]
        )
        for host in hosts:
            ports = db.get_ports_for_host(conn, host["id"])
            if not ports:
                writer.writerow(
                    [host["ip"], host["state"], host["mac"], host["vendor"],
                     host["hostname"], host["os_guess"], host["os_accuracy"],
                     "", "", "", "", "", ""]
                )
                continue
            for port in ports:
                writer.writerow(
                    [host["ip"], host["state"], host["mac"], host["vendor"],
                     host["hostname"], host["os_guess"], host["os_accuracy"],
                     port["protocol"], port["port"], port["state"],
                     port["service"], port["product"], port["version"]]
                )


def print_diff(conn: sqlite3.Connection, from_scan_id: int, to_scan_id: int) -> None:
    old_hosts = {h["ip"]: h for h in db.get_hosts_for_scan(conn, from_scan_id)}
    new_hosts = {h["ip"]: h for h in db.get_hosts_for_scan(conn, to_scan_id)}

    added = sorted(set(new_hosts) - set(old_hosts))
    removed = sorted(set(old_hosts) - set(new_hosts))

    print(f"스캔 #{from_scan_id} -> #{to_scan_id} 변경 사항")
    print(f"신규 호스트 ({len(added)}): {', '.join(added) or '-'}")
    print(f"사라진 호스트 ({len(removed)}): {', '.join(removed) or '-'}")
