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
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
RELEASE = ROOT / "release"
ZIP_NAME = "ip_search_portable"

# dist/ 아래에서 배포 zip에 절대 포함하면 안 되는 것들 - 특히 "data"는
# 실행 중 생성되는 스캔 결과(JSON)가 쌓이는 곳이라, 개발 중 실수로 dist/에서
# 직접 실행해 생긴 실제 네트워크/개인정보가 섞여 배포될 위험이 있다.
EXCLUDED_TOP_LEVEL = {"data"}

INSTALL_NOTE = """ip_search 설치 안내

1. 이 폴더(또는 이 zip의 압축을 푼 폴더) 전체를 원하는 위치에 복사하세요.
2. config.example.yaml을 config.yaml로 복사하세요.
3. 이 PC에 Npcap이 설치되어 있지 않다면 https://npcap.com 에서 최초 1회 설치하세요.
   (nmap 실행에 필요한 윈도우 패킷 드라이버이며, 이 프로그램에는 포함되어 있지
   않습니다. 한 번만 설치하면 이후에는 폴더만 복사해서 재사용할 수 있습니다.)
4. ip_search.exe를 실행하세요. 창이 뜨면 "내 네트워크 스캔" 버튼을 누르세요.

스캔 트래픽은 보안 장비(IDS/IPS)에 공격으로 오탐될 수 있으니, 관리 권한이
있는 내부망에서만 사용하고 필요하면 보안 담당자에게 미리 알려두세요.
"""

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


def clean() -> None:
    # 이전 빌드 잔재(특히 실행 중 생성됐을 수 있는 dist/data의 스캔 결과)를
    # 확실히 지우고 시작한다.
    shutil.rmtree(DIST, ignore_errors=True)
    shutil.rmtree(ROOT / "build", ignore_errors=True)


def build_exe() -> None:
    subprocess.run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--onefile",
            "--windowed",
            "--name",
            "ip_search",
            "--distpath",
            str(DIST),
            "--workpath",
            str(ROOT / "build"),
            str(ROOT / "run_gui.py"),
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


def write_install_note() -> None:
    # 파일명은 ASCII로 - zip 안의 비ASCII 파일명은 어떤 도구로 푸느냐에 따라
    # 인코딩이 깨지는 경우가 많다 (내용은 한글이어도 괜찮다).
    (DIST / "INSTALL.txt").write_text(INSTALL_NOTE, encoding="utf-8")


def zip_dist() -> Path:
    RELEASE.mkdir(parents=True, exist_ok=True)
    zip_path = RELEASE / f"{ZIP_NAME}.zip"
    if zip_path.exists():
        zip_path.unlink()

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in DIST.rglob("*"):
            if path.is_dir():
                continue
            rel = path.relative_to(DIST)
            if rel.parts[0] in EXCLUDED_TOP_LEVEL:
                continue
            zf.write(path, rel)

    return zip_path


def main() -> None:
    nmap_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(r"C:\Program Files (x86)\Nmap")
    if not (nmap_dir / "nmap.exe").exists():
        print(f"nmap.exe를 찾을 수 없습니다: {nmap_dir}")
        sys.exit(1)

    clean()
    build_exe()
    bundle_nmap(nmap_dir)
    shutil.copy2(ROOT / "config.example.yaml", DIST / "config.example.yaml")
    write_install_note()
    zip_path = zip_dist()

    print(f"\n배포 폴더 준비 완료: {DIST}")
    print(f"배포용 압축파일: {zip_path}")
    print("이 zip을 그대로 전달하면 받은 사람은 압축만 풀고 설치안내.txt대로 하면 된다.")


if __name__ == "__main__":
    main()
