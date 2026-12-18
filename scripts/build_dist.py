"""배포용 ip_search.exe + 휴대용 nmap 번들을 dist/ 아래에 만든다.

사용법: python scripts/build_dist.py [nmap 설치 경로]
nmap 설치 경로 기본값은 "C:\\Program Files (x86)\\Nmap" (로컬에 설치된 nmap).

Npcap(패킷 캡처 드라이버)은 번들에 포함하지 않는다 - 윈도우 커널 드라이버라
휴대용으로 만들 수 없고 재배포 조건도 nmap과 달라서, 배포 대상 PC에는
https://npcap.com 에서 최초 1회 별도 설치가 필요하다.
"""

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"

NMAP_FILES = [
    "nmap.exe",
    "libcrypto-3.dll",
    "libssl-3.dll",
    "libssh2.dll",
    "zlibwapi.dll",
    "ca-bundle.crt",
    "nmap-mac-prefixes",
    "nmap-os-db",
    "nmap-protocols",
    "nmap-rpc",
    "nmap-service-probes",
    "nmap-services",
    "nse_main.lua",
    "LICENSE",
    "3rd-party-licenses.txt",
]
NMAP_DIRS = ["nselib", "scripts", "licenses"]


def build_exe() -> None:
    subprocess.run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--onefile",
            "--name",
            "ip_search",
            "--add-data",
            f"{ROOT / 'src' / 'templates'};templates",
            "--distpath",
            str(DIST),
            "--workpath",
            str(ROOT / "build"),
            str(ROOT / "run_app.py"),
        ],
        check=True,
        cwd=ROOT,
    )


def bundle_nmap(nmap_install_dir: Path) -> None:
    dest = DIST / "nmap"
    dest.mkdir(parents=True, exist_ok=True)
    for name in NMAP_FILES:
        src = nmap_install_dir / name
        if src.exists():
            shutil.copy2(src, dest / name)
    for name in NMAP_DIRS:
        src = nmap_install_dir / name
        if src.exists():
            shutil.copytree(src, dest / name, dirs_exist_ok=True)


def main() -> None:
    nmap_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(r"C:\Program Files (x86)\Nmap")
    if not (nmap_dir / "nmap.exe").exists():
        print(f"nmap.exe를 찾을 수 없습니다: {nmap_dir}")
        sys.exit(1)

    build_exe()
    bundle_nmap(nmap_dir)
    shutil.copy2(ROOT / "config.example.yaml", DIST / "config.example.yaml")

    print(f"\n배포 폴더 준비 완료: {DIST}")
    print("Npcap이 설치되어 있지 않다면 https://npcap.com 에서 최초 1회 설치해야 합니다.")
    print("config.example.yaml을 config.yaml로 복사한 뒤 ip_search.exe를 실행하세요.")


if __name__ == "__main__":
    main()
