import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .config import load_config
from .csv_export import hosts_to_csv_bytes
from .netinfo import NetworkDetectionError, get_local_subnet_range
from .scan_service import TargetError, hosts_missing_mac_vendor, save_scan_json, validate_target
from .scanner import ScanError, find_bundled_nmap, run_scan

COLUMNS = [
    ("ip", "IP", 120),
    ("hostname", "호스트명", 140),
    ("vendor", "제조사", 180),
    ("mac", "MAC", 140),
    ("state", "상태", 60),
    ("os_guess", "OS", 160),
    ("ports", "열린 포트", 220),
]


def _open_ports_text(host: dict) -> str:
    ports = [p for p in host.get("ports", []) if p.get("state") == "open"]
    return ", ".join(
        f"{p['protocol']}/{p['port']}" + (f" {p['service']}" if p.get("service") else "")
        for p in ports
    )


class IpSearchApp(tk.Tk):
    def __init__(self, config_path: str):
        super().__init__()
        self.title("내부망 IP 조사")
        self.geometry("900x560")
        self.minsize(640, 400)

        config = load_config(config_path)
        self.modes = config["scan"]["modes"]
        self.nmap_path = find_bundled_nmap()
        self.last_hosts: list[dict] = []
        self.manual_visible = False
        self._result_queue: queue.Queue = queue.Queue()

        self._build_widgets()
        self.after(100, self._poll_results)

    def _build_widgets(self) -> None:
        self.top_frame = ttk.Frame(self, padding=10)
        self.top_frame.pack(fill="x")

        self.scan_local_btn = ttk.Button(
            self.top_frame, text="내 네트워크 스캔", command=self.on_scan_local
        )
        self.scan_local_btn.pack(side="left")

        self.csv_btn = ttk.Button(
            self.top_frame, text="CSV 저장", command=self.on_save_csv, state="disabled"
        )
        self.csv_btn.pack(side="left", padx=(8, 0))

        self.toggle_btn = ttk.Button(self.top_frame, text="직접 입력 ▸", command=self.toggle_manual)
        self.toggle_btn.pack(side="left", padx=(8, 0))

        self.manual_frame = ttk.Frame(self, padding=(10, 0, 10, 8))
        self.target_var = tk.StringVar()
        self.mode_var = tk.StringVar(value="discovery")

        ttk.Entry(self.manual_frame, textvariable=self.target_var, width=28).pack(side="left")
        mode_names = [m for m in self.modes if m != "local_discovery"] or ["discovery"]
        if self.mode_var.get() not in mode_names:
            self.mode_var.set(mode_names[0])
        ttk.Combobox(
            self.manual_frame,
            textvariable=self.mode_var,
            values=mode_names,
            state="readonly",
            width=15,
        ).pack(side="left", padx=(8, 0))
        self.scan_manual_btn = ttk.Button(
            self.manual_frame, text="스캔 시작", command=self.on_scan_manual
        )
        self.scan_manual_btn.pack(side="left", padx=(8, 0))
        # 기본은 숨김 상태 (toggle_manual로 펼침)

        status_frame = ttk.Frame(self, padding=(10, 4))
        status_frame.pack(fill="x")
        self.status_var = tk.StringVar()
        self.error_var = tk.StringVar()
        self.warning_var = tk.StringVar()
        ttk.Label(status_frame, textvariable=self.status_var, foreground="#555").pack(anchor="w")
        ttk.Label(status_frame, textvariable=self.error_var, foreground="#c0392b").pack(anchor="w")
        ttk.Label(status_frame, textvariable=self.warning_var, foreground="#a96b00").pack(anchor="w")

        table_frame = ttk.Frame(self, padding=10)
        table_frame.pack(fill="both", expand=True)

        self.tree = ttk.Treeview(table_frame, columns=[c[0] for c in COLUMNS], show="headings")
        for key, label, width in COLUMNS:
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor="w")

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

    def toggle_manual(self) -> None:
        if self.manual_visible:
            self.manual_frame.pack_forget()
            self.toggle_btn.config(text="직접 입력 ▸")
        else:
            self.manual_frame.pack(fill="x", after=self.top_frame)
            self.toggle_btn.config(text="직접 입력 ▾")
        self.manual_visible = not self.manual_visible

    # --- scan actions ---

    def on_scan_local(self) -> None:
        self._set_busy(True)
        self._run_async(self._do_scan_local)

    def on_scan_manual(self) -> None:
        target_raw = self.target_var.get()
        mode = self.mode_var.get()
        self._set_busy(True)
        self._run_async(lambda: self._do_scan_manual(target_raw, mode))

    def _run_async(self, fn) -> None:
        threading.Thread(target=self._worker, args=(fn,), daemon=True).start()

    def _worker(self, fn) -> None:
        # 워커 스레드에서는 큐에 결과만 넣는다 - tkinter 위젯 조작과 after()
        # 예약은 반드시 메인 스레드(mainloop)에서만 안전하게 동작한다.
        try:
            target, hosts, warning = fn()
            self._result_queue.put(("success", target, hosts, warning))
        except (TargetError, NetworkDetectionError, ScanError) as e:
            self._result_queue.put(("error", str(e)))
        except Exception as e:  # 예상 못한 오류도 사용자에게 그대로 보여준다
            self._result_queue.put(("error", f"예상치 못한 오류: {e}"))

    def _poll_results(self) -> None:
        try:
            while True:
                item = self._result_queue.get_nowait()
                if item[0] == "success":
                    _, target, hosts, warning = item
                    self._on_scan_success(target, hosts, warning)
                else:
                    _, message = item
                    self._on_scan_error(message)
        except queue.Empty:
            pass
        finally:
            self.after(100, self._poll_results)

    def _do_scan_local(self):
        target = validate_target(get_local_subnet_range())
        mode = "local_discovery"
        result = run_scan([target], self.modes[mode], nmap_path=self.nmap_path)
        save_scan_json(target, mode, self.modes[mode], result)
        warning = (
            "MAC/제조사 정보를 얻지 못했습니다. 관리자 권한으로 재실행이 필요할 수 있습니다."
            if hosts_missing_mac_vendor(result["hosts"])
            else None
        )
        return target, result["hosts"], warning

    def _do_scan_manual(self, target_raw: str, mode: str):
        if mode not in self.modes:
            raise TargetError(f"알 수 없는 모드: {mode}")
        target = validate_target(target_raw)
        result = run_scan([target], self.modes[mode], nmap_path=self.nmap_path)
        save_scan_json(target, mode, self.modes[mode], result)
        return target, result["hosts"], None

    def _on_scan_success(self, target: str, hosts: list[dict], warning: str | None) -> None:
        self.last_hosts = hosts
        self.error_var.set("")
        self.warning_var.set(warning or "")
        self.status_var.set(
            f"대상: {target} / 발견된 호스트: {len(hosts)}개"
            if hosts
            else "활성 호스트를 찾지 못했습니다."
        )
        self._render_hosts(hosts)
        self.csv_btn.config(state="normal" if hosts else "disabled")
        self._set_busy(False)

    def _on_scan_error(self, message: str) -> None:
        self.error_var.set(message)
        self.warning_var.set("")
        self.status_var.set("")
        self._set_busy(False)

    def _set_busy(self, busy: bool) -> None:
        state = "disabled" if busy else "normal"
        self.scan_local_btn.config(state=state)
        self.scan_manual_btn.config(state=state)
        if busy:
            self.error_var.set("")
            self.status_var.set("스캔 중... (대역이 클수록 오래 걸릴 수 있습니다)")

    def _render_hosts(self, hosts: list[dict]) -> None:
        self.tree.delete(*self.tree.get_children())
        for host in hosts:
            self.tree.insert(
                "",
                "end",
                values=(
                    host.get("ip", ""),
                    host.get("hostname") or "-",
                    host.get("vendor") or "-",
                    host.get("mac") or "-",
                    host.get("state", ""),
                    host.get("os_guess") or "-",
                    _open_ports_text(host) or "-",
                ),
            )

    def on_save_csv(self) -> None:
        if not self.last_hosts:
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV", "*.csv")],
            initialfile="ip_search_result.csv",
        )
        if not path:
            return
        with open(path, "wb") as f:
            f.write(hosts_to_csv_bytes(self.last_hosts))
        messagebox.showinfo("ip_search", f"CSV로 저장했습니다:\n{path}")


def main(config_path: str = "config.yaml") -> None:
    app = IpSearchApp(config_path)
    app.mainloop()
