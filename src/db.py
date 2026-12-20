import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    targets TEXT NOT NULL,
    nmap_args TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    ip TEXT NOT NULL,
    mac TEXT,
    vendor TEXT,
    hostname TEXT,
    state TEXT NOT NULL,
    os_guess TEXT,
    os_accuracy INTEGER
);

CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id),
    protocol TEXT NOT NULL,
    port INTEGER NOT NULL,
    state TEXT NOT NULL,
    service TEXT,
    product TEXT,
    version TEXT
);

CREATE INDEX IF NOT EXISTS idx_hosts_scan_id ON hosts(scan_id);
CREATE INDEX IF NOT EXISTS idx_ports_host_id ON ports(host_id);
"""


def connect(db_path: str) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn


def insert_scan(conn: sqlite3.Connection, started_at: str, finished_at: str, targets: str, nmap_args: str) -> int:
    cur = conn.execute(
        "INSERT INTO scans (started_at, finished_at, targets, nmap_args) VALUES (?, ?, ?, ?)",
        (started_at, finished_at, targets, nmap_args),
    )
    conn.commit()
    return cur.lastrowid


def insert_host(conn: sqlite3.Connection, scan_id: int, host: dict) -> int:
    cur = conn.execute(
        """INSERT INTO hosts (scan_id, ip, mac, vendor, hostname, state, os_guess, os_accuracy)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            scan_id,
            host["ip"],
            host.get("mac"),
            host.get("vendor"),
            host.get("hostname"),
            host["state"],
            host.get("os_guess"),
            host.get("os_accuracy"),
        ),
    )
    conn.commit()
    return cur.lastrowid


def insert_port(conn: sqlite3.Connection, host_id: int, port: dict) -> None:
    conn.execute(
        """INSERT INTO ports (host_id, protocol, port, state, service, product, version)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (
            host_id,
            port["protocol"],
            port["port"],
            port["state"],
            port.get("service"),
            port.get("product"),
            port.get("version"),
        ),
    )
    conn.commit()


def latest_scan_ids(conn: sqlite3.Connection, limit: int = 2) -> list[int]:
    rows = conn.execute(
        "SELECT id FROM scans ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [row[0] for row in rows]


def get_hosts_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM hosts WHERE scan_id = ?", (scan_id,)).fetchall()
    conn.row_factory = None
    return rows


def get_ports_for_host(conn: sqlite3.Connection, host_id: int) -> list[sqlite3.Row]:
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM ports WHERE host_id = ?", (host_id,)).fetchall()
    conn.row_factory = None
    return rows
