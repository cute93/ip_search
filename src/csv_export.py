import csv
import io

COLUMNS = ["ip", "hostname", "vendor", "mac", "state"]


def hosts_to_csv_bytes(hosts: list[dict]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(COLUMNS)
    for host in hosts:
        writer.writerow([host.get(col) or "" for col in COLUMNS])
    return buf.getvalue().encode("utf-8-sig")
