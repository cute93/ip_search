import sys
from pathlib import Path


def app_dir() -> Path:
    """실행 파일(또는 프로젝트)이 위치한 디렉터리.
    PyInstaller로 빌드된 exe에서는 exe 경로 기준, 개발 중에는 프로젝트 루트 기준."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).resolve().parent.parent
