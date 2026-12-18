import sys
import threading
import webbrowser
from pathlib import Path

from src.web import create_app

HOST = "127.0.0.1"
PORT = 5000


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    return Path(__file__).parent


def resolve_config_path() -> Path:
    base = app_dir()
    config_path = base / "config.yaml"
    if config_path.exists():
        return config_path
    return base / "config.example.yaml"


def main() -> None:
    config_path = resolve_config_path()
    if not config_path.exists():
        print(f"설정 파일을 찾을 수 없습니다: {config_path}")
        input("종료하려면 Enter를 누르세요...")
        return

    app = create_app(str(config_path))
    threading.Timer(1.0, lambda: webbrowser.open(f"http://{HOST}:{PORT}")).start()
    print(f"ip_search 실행 중: http://{HOST}:{PORT} (종료하려면 이 창을 닫으세요)")
    app.run(host=HOST, port=PORT, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
