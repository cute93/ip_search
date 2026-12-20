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

## 네이티브 윈도우 GUI
브라우저 없이, tkinter로 만든 독립 창에서 바로 쓸 수 있다. 추가 런타임 설치 없이 (tkinter는 파이썬 표준 라이브러리) 동작한다.
```
python run_gui.py
```
"내 네트워크 스캔" 버튼 하나로 바로 결과가 뜨고, "CSV 저장" 버튼으로 원하는 위치에 저장한다. "직접 입력" 토글을 펼치면 CIDR(`10.13.55.0/24`)이나 마지막 옥텟 범위(`10.13.55.0-255`)를 수동으로 넣어 discovery/full 모드로도 스캔할 수 있다(한 번에 최대 4096개 호스트). 스캔마다 결과가 `data/scans/`에 JSON으로도 남는다.

## 웹 UI
브라우저 기반으로 쓰고 싶으면 이 방식도 그대로 남아있다(API로 다른 프로그램과 연동할 때도 유용).
```
python -m src.web
# http://127.0.0.1:5000 접속
```

## 실행파일(.exe) 빌드
Python 설치 없이 배포하고 싶을 때, PyInstaller로 단일 실행파일을 만들 수 있다. `--windowed`로 빌드하므로 콘솔창 없이 GUI 창만 뜬다.

```
pip install pyinstaller
pyinstaller --onefile --windowed --name ip_search run_gui.py
```

결과물은 `dist/ip_search.exe`. 이 경우 **배포 대상 PC에도 nmap이 따로 설치되어 있어야 한다** (exe에는 포함되지 않음). exe와 같은 폴더에 `config.yaml`(또는 `config.example.yaml`)을 함께 두면 그 파일을 읽는다.

(웹 버전을 exe로 빌드하려면 `pyinstaller --onefile --name ip_search_web --add-data "src/templates;templates" run_app.py`처럼 `run_app.py`를 대상으로 하면 된다.)

### 포터블 배포판 (nmap 포함 + zip 압축)
`scripts/build_dist.py`를 쓰면 (네이티브 GUI) exe 빌드와 함께, 로컬에 설치된 nmap 바이너리 일부(실행에 필요한 것만, Zenmap GUI 등은 제외)를 `dist/nmap/`에 복사해 번들로 만들고, `INSTALL.txt` 설치 안내문을 넣은 뒤 `release/ip_search_portable.zip`으로 통째로 압축까지 해준다. `ip_search.exe`는 같은 폴더의 `nmap/nmap.exe`를 시스템 PATH보다 우선해서 찾으므로, 대상 PC에 Python/nmap을 따로 설치할 필요 없이 이 zip 하나만 전달하면 된다(Npcap은 예외 - 아래 참고).

```
pip install pyinstaller
python scripts/build_dist.py                              # 기본: C:\Program Files (x86)\Nmap 에서 복사
python scripts/build_dist.py "C:\다른\nmap\설치경로"        # 다른 경로에서 복사하고 싶을 때
```

받는 사람은 `release/ip_search_portable.zip`의 압축만 풀고 `INSTALL.txt`대로 하면 된다. `dist/`는 매번 빌드 전에 완전히 비우고 새로 만들기 때문에, 실행 중 생성되는 `data/scans/` 스캔 기록(실제 호스트명·개인정보가 들어있을 수 있다)이 실수로 배포판에 섞여 들어가지 않는다.

**Npcap은 포함되지 않는다.** nmap이 윈도우에서 패킷을 주고받는 데 쓰는 커널 드라이버라 휴대용으로 묶을 수 없고, 재배포 조건도 nmap 본체와 달라서 각 PC에 최초 1회 [npcap.com](https://npcap.com)에서 직접 설치해야 한다. 그 이후로는 폴더만 복사해서 재사용 가능하다.

## 주의
스캔 트래픽은 IDS/IPS에 공격으로 오탐될 수 있으니 보안팀에 사전 공유하고, 자신이 관리 권한을 가진 네트워크 대역에만 실행할 것.
