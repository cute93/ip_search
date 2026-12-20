import json
import re
import sys
from pathlib import Path

from flask import Flask, Response, jsonify, render_template, request

from .config import load_config
from .csv_export import hosts_to_csv_bytes
from .netinfo import NetworkDetectionError, get_local_subnet_range
from .scan_service import (
    SCANS_DIR,
    TargetError,
    hosts_missing_mac_vendor,
    save_scan_json,
    validate_target,
)
from .scanner import ScanError, find_bundled_nmap, run_scan

SCAN_FILENAME_RE = re.compile(r"^\d{8}T\d{6}Z_[0-9A-Za-z_]+\.json$")


def _templates_dir() -> str:
    # PyInstaller(--onefile)로 빌드되면 데이터 파일이 sys._MEIPASS 아래로 풀린다.
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
    return str(base / "templates")


def create_app(config_path: str = "config.yaml") -> Flask:
    app = Flask(__name__, template_folder=_templates_dir())
    config = load_config(config_path)
    app.config["SCAN_MODES"] = config["scan"]["modes"]
    app.config["NMAP_PATH"] = find_bundled_nmap()

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.post("/api/scan")
    def api_scan():
        payload = request.get_json(silent=True) or {}
        modes = app.config["SCAN_MODES"]

        mode = payload.get("mode", "discovery")
        if mode not in modes:
            return jsonify({"error": f"알 수 없는 모드: {mode}"}), 400

        try:
            target = validate_target(payload.get("target", ""))
        except TargetError as e:
            return jsonify({"error": str(e)}), 400

        try:
            result = run_scan([target], modes[mode], nmap_path=app.config["NMAP_PATH"])
        except ScanError as e:
            return jsonify({"error": str(e)}), 500

        saved_path = save_scan_json(target, mode, modes[mode], result)
        result["target"] = target
        result["mode"] = mode
        result["saved_to"] = str(saved_path)
        result["scan_file"] = saved_path.name
        return jsonify(result)

    @app.post("/api/scan-local")
    def api_scan_local():
        modes = app.config["SCAN_MODES"]
        mode = "local_discovery"
        if mode not in modes:
            return jsonify({"error": f"설정에 '{mode}' 모드가 없습니다."}), 500

        try:
            target = get_local_subnet_range()
        except NetworkDetectionError as e:
            return jsonify({"error": str(e)}), 503

        try:
            target = validate_target(target)
        except TargetError as e:
            return jsonify({"error": str(e)}), 400

        try:
            result = run_scan([target], modes[mode], nmap_path=app.config["NMAP_PATH"])
        except ScanError as e:
            return jsonify({"error": str(e)}), 500

        saved_path = save_scan_json(target, mode, modes[mode], result)
        result["target"] = target
        result["mode"] = mode
        result["detected_target"] = target
        result["saved_to"] = str(saved_path)
        result["scan_file"] = saved_path.name

        if hosts_missing_mac_vendor(result["hosts"]):
            result["warning"] = (
                "MAC/제조사 정보를 얻지 못했습니다. 관리자 권한으로 재실행이 필요할 수 있습니다."
            )

        return jsonify(result)

    @app.get("/api/scan-files/<filename>/csv")
    def api_scan_file_csv(filename: str):
        if not SCAN_FILENAME_RE.match(filename):
            return jsonify({"error": "잘못된 파일명입니다."}), 404

        path = (SCANS_DIR / filename).resolve()
        if SCANS_DIR.resolve() not in path.parents or not path.is_file():
            return jsonify({"error": "스캔 결과 파일을 찾을 수 없습니다."}), 404

        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        csv_bytes = hosts_to_csv_bytes(data.get("hosts", []))
        return Response(
            csv_bytes,
            mimetype="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{path.stem}.csv"'},
        )

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, threaded=True)
