# 작업 로그

## 2026-12-17 (test01-branch)

### 완료
- `test01-branch` 생성, 계획 1(nmap 래핑, `plans/plan-1-nmap-wrapper.md`) 구현
  - `src/scanner.py`, `src/db.py`, `src/report.py`, `src/cli.py` (scan/report/diff)
- 실제 스캔 테스트: `10.13.55.0/24` discovery 모드로 활성 호스트 86대 발견 (MAC/벤더 포함)
- `full` 모드(`-sV -O --max-rate 300`) 단일 호스트(10.13.55.1) 테스트 성공
  - 포트 전부 filtered, OS는 "핑거프린트 과다 일치로 특정 불가" — 정상 동작 확인, 관리자 권한 문제 아님
- 웹 UI 추가 (`src/web.py`, `src/templates/index.html`)
  - IP 대역 입력 + 모드 선택 → 스캔 → 결과 표, 스캔마다 `data/scans/*.json` 저장
  - 입력 검증(CIDR/옥텟범위만 허용, 최대 4096대) 포함
  - `python -m src.web` → http://127.0.0.1:5000, 브라우저로 직접 열어 확인함
- 전부 커밋/푸시 완료 (origin/test01-branch)

### 환경 메모
- nmap은 `C:\Program Files (x86)\Nmap`에 설치됨, 시스템 PATH에는 아직 미등록
  → 새 터미널 세션에서는 `export PATH="$PATH:/c/Program Files (x86)/Nmap"` 먼저 실행 필요 (또는 터미널 재시작으로 PATH 갱신)
- `config.yaml`은 gitignore 대상 — 로컬에만 존재, 새 환경에서는 `config.example.yaml` 복사해서 써야 함

### 미결정 / 다음에 할 일
- `full` 모드로 **전체** `10.13.55.0/24`(256대) 스캔을 돌릴지 결정 안 됨
  - `--max-rate 300` 제한 때문에 15~30분 이상 소요 예상
  - 보안팀 사전 공유 여부도 확인 필요 (IDS 오탐 가능성, README 참고)
- 계획 2(`plan-2-wmi-ad.md`), 계획 3(`plan-3-passive-monitoring.md`)는 아직 미구현
