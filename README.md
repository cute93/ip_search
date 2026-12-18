# ip_search — 내부망 IP 대역 조사 도구 (계획 1: nmap 래핑)

`plans/plan-1-nmap-wrapper.md` 설계안의 구현체. nmap을 서브프로세스로 호출해 내부망 대역의 활성 호스트/포트/OS 정보를 수집하고 SQLite에 누적 저장한다.

## 사전 요구사항
- [nmap](https://nmap.org/download.html) 설치 및 PATH 등록
- Python 3.10+
- `full` 모드(OS 추정, SYN 스캔)는 관리자/root 권한 필요

```
pip install -r requirements.txt
```

## 설정
`config.example.yaml`을 `config.yaml`로 복사한 뒤, **반드시 관리 권한을 보유한 내부망 대역만** `scan.targets`에 명시한다.

```yaml
scan:
  targets:
    - "192.168.0.0/24"
```

## 사용법
```
python -m src.cli scan --mode discovery      # 활성 호스트만 빠르게 탐지 (-sn)
python -m src.cli scan --mode full           # 포트/서비스/OS까지 탐지 (관리자 권한 필요)
python -m src.cli report                     # 최신 스캔 결과 출력
python -m src.cli report --csv out.csv       # CSV로 내보내기
python -m src.cli diff                       # 최근 두 스캔 간 호스트 변경 비교
```

## 웹 UI
브라우저에서 IP 대역을 입력하고 스캔 버튼을 누르면 결과를 바로 확인할 수 있다. 스캔마다 결과가 `data/scans/`에 JSON 파일로 저장된다.
```
python -m src.web
# http://127.0.0.1:5000 접속
```
입력 형식: CIDR(`10.13.55.0/24`) 또는 마지막 옥텟 범위(`10.13.55.0-255`), 한 번에 최대 4096개 호스트.

## 실행파일(.exe) 빌드
Python 설치 없이 배포하고 싶을 때, PyInstaller로 단일 실행파일을 만들 수 있다. 실행 시 브라우저가 자동으로 열린다.

```
pip install pyinstaller
pyinstaller --onefile --name ip_search --add-data "src/templates;templates" run_app.py
```

결과물은 `dist/ip_search.exe`. **배포 대상 PC에도 nmap은 따로 설치되어 있어야 한다** (exe에는 포함되지 않음, `full` 모드는 관리자 권한 필요). exe와 같은 폴더에 `config.yaml`(또는 `config.example.yaml`)을 함께 두면 그 파일을 읽는다.

## 주의
스캔 트래픽은 IDS/IPS에 공격으로 오탐될 수 있으니 보안팀에 사전 공유하고, 자신이 관리 권한을 가진 네트워크 대역에만 실행할 것.
