from pathlib import Path

from src.gui import main as gui_main
from src.paths import app_dir


def resolve_config_path() -> Path:
    base = app_dir()
    config_path = base / "config.yaml"
    if config_path.exists():
        return config_path
    return base / "config.example.yaml"


def show_startup_error(message: str) -> None:
    print(message)
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("ip_search", message)
        root.destroy()
    except Exception:
        pass  # Tk 자체를 못 띄우는 환경이면 콘솔 메시지만으로 대체


def main() -> None:
    config_path = resolve_config_path()
    if not config_path.exists():
        show_startup_error(
            f"설정 파일을 찾을 수 없습니다: {config_path}\n"
            "config.example.yaml을 config.yaml로 복사했는지 확인하세요."
        )
        return

    try:
        gui_main(str(config_path))
    except Exception as e:
        show_startup_error(f"프로그램 실행 중 오류가 발생했습니다:\n{e}")


if __name__ == "__main__":
    main()
