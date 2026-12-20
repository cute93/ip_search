import argparse

from . import db, report
from .config import load_config
from .scanner import ScanError, run_scan


def cmd_scan(args: argparse.Namespace) -> None:
    config = load_config(args.config)
    targets = args.targets or config["scan"]["targets"]
    nmap_args = config["scan"]["modes"].get(args.mode)
    if nmap_args is None:
        raise SystemExit(f"알 수 없는 모드: {args.mode}")

    print(f"스캔 시작: targets={targets} mode={args.mode} ({nmap_args})")
    try:
        result = run_scan(targets, nmap_args)
    except ScanError as e:
        raise SystemExit(str(e)) from e

    conn = db.connect(config["db"]["path"])
    scan_id = db.insert_scan(
        conn, result["started_at"], result["finished_at"], ",".join(targets), nmap_args
    )
    for host in result["hosts"]:
        host_id = db.insert_host(conn, scan_id, host)
        for port in host["ports"]:
            db.insert_port(conn, host_id, port)

    print(f"스캔 완료 (scan_id={scan_id}), 호스트 {len(result['hosts'])}개 발견")
    report.print_scan_report(conn, scan_id)


def cmd_report(args: argparse.Namespace) -> None:
    config = load_config(args.config)
    conn = db.connect(config["db"]["path"])
    if args.scan_id:
        scan_id = args.scan_id
    else:
        latest = db.latest_scan_ids(conn, limit=1)
        if not latest:
            raise SystemExit("저장된 스캔 기록이 없습니다. 먼저 'scan' 명령을 실행하세요.")
        scan_id = latest[0]

    report.print_scan_report(conn, scan_id)
    if args.csv:
        report.export_csv(conn, scan_id, args.csv)
        print(f"CSV 저장됨: {args.csv}")


def cmd_diff(args: argparse.Namespace) -> None:
    config = load_config(args.config)
    conn = db.connect(config["db"]["path"])

    if args.from_id and args.to_id:
        from_id, to_id = args.from_id, args.to_id
    else:
        ids = db.latest_scan_ids(conn, limit=2)
        if len(ids) < 2:
            raise SystemExit("비교할 스캔 기록이 2개 이상 필요합니다.")
        to_id, from_id = ids[0], ids[1]

    report.print_diff(conn, from_id, to_id)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ip_search", description="내부망 IP 대역 조사 도구 (nmap 래핑)")
    parser.add_argument("--config", default="config.yaml", help="설정 파일 경로 (기본: config.yaml)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_scan = subparsers.add_parser("scan", help="대상 대역을 스캔해 DB에 저장")
    p_scan.add_argument("--mode", choices=["discovery", "full"], default="discovery",
                         help="discovery: 활성 호스트만 탐지(-sn), full: 포트/OS까지 탐지 (기본: discovery)")
    p_scan.add_argument("--targets", nargs="*", help="설정 파일 대신 사용할 CIDR 대역 목록")
    p_scan.set_defaults(func=cmd_scan)

    p_report = subparsers.add_parser("report", help="저장된 스캔 결과를 출력/내보내기")
    p_report.add_argument("--scan-id", type=int, help="조회할 scan id (기본: 최신 스캔)")
    p_report.add_argument("--csv", help="CSV로 내보낼 경로")
    p_report.set_defaults(func=cmd_report)

    p_diff = subparsers.add_parser("diff", help="두 스캔 결과 간 호스트 변경 비교")
    p_diff.add_argument("--from-id", type=int, dest="from_id", help="비교 기준(이전) scan id")
    p_diff.add_argument("--to-id", type=int, dest="to_id", help="비교 대상(이후) scan id")
    p_diff.set_defaults(func=cmd_diff)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
