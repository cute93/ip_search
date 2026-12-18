import ctypes
import threading
import traceback
import webbrowser
from pathlib import Path

from src.paths import app_dir
from src.web import create_app

HOST = "127.0.0.1"
PORT = 5000


def show_error_dialog(title: str, message: str) -> None:
    print(message)
    try:
        ctypes.windll.user32.MessageBoxW(None, message, title, 0x10)  # MB_ICONERROR
    except Exception:
        pass  # 윈도우 데스크톱 환경이 아니면(windll 없음) 콘솔 메시지만으로 대체


def pause_before_exit() -> None:
    try:
        input("\n종료하려면 Enter를 누르세요...")
    except EOFError:
        pass


def resolve_config_path() -> Path:
    base = app_dir()
    config_path = base / "config.yaml"
    if config_path.exists():
        return config_path
    return base / "config.example.yaml"


def main() -> None:
    config_path = resolve_config_path()
    if not config_path.exists():
        show_error_dialog(
            "ip_search - 설정 파일 없음",
            f"설정 파일을 찾을 수 없습니다: {config_path}\n"
            "config.example.yaml을 config.yaml로 복사했는지 확인하세요.",
        )
        pause_before_exit()
        return

    try:
        app = create_app(str(config_path))
    except Exception as e:
        show_error_dialog("ip_search - 설정 오류", f"설정을 불러오는 중 오류가 발생했습니다:\n{e}")
        pause_before_exit()
        return

    threading.Timer(1.0, lambda: webbrowser.open(f"http://{HOST}:{PORT}")).start()
    print(f"ip_search 실행 중: http://{HOST}:{PORT} (종료하려면 이 창을 닫으세요)")

    try:
        app.run(host=HOST, port=PORT, threaded=True, use_reloader=False)
    except OSError as e:
        if getattr(e, "winerror", None) == 10048 or "Address already in use" in str(e):
            message = (
                f"포트 {PORT}번이 이미 사용 중입니다.\n"
                "ip_search가 이미 실행 중인지 확인하거나, 해당 포트를 쓰는 다른 프로그램을 "
                "종료한 뒤 다시 시도하세요."
            )
        else:
            message = f"서버를 시작하지 못했습니다:\n{e}"
        show_error_dialog("ip_search - 실행 오류", message)
        pause_before_exit()
    except Exception as e:
        message = "예상치 못한 오류가 발생했습니다:\n" + "".join(
            traceback.format_exception_only(type(e), e)
        )
        show_error_dialog("ip_search - 오류", message)
        pause_before_exit()


if __name__ == "__main__":
    main()
