# HACKHUB LAB v11

HACKHUB LAB은 HTML/CSS/JavaScript로 구성된 브라우저 기반 사이버보안 학습용 가상 터미널입니다. GitHub Pages에 배포할 수 있으며 Python 서버, 패키지 설치 또는 별도 백엔드는 필요하지 않습니다.

> **안전·실행 범위:** 모든 명령은 브라우저 내 고정 합성 데이터와 가상 상태만 다룹니다. 실제 셸·Linux 도구·프로세스·파일·방화벽·계정·네트워크·DNS·HTTP 요청은 실행하거나 변경하지 않습니다. 실제 시스템에 연결할 수 있는 터미널이 아닙니다.

## v11 주요 수정

- 명령 옵션을 단순히 인식하는 데서 그치지 않고, 선택된 샘플 행·표시 형식·필터·출력 섹션에 반영하도록 수정했습니다.
- 도움말에 구현된 옵션 부분집합, 인수 형식, 안전 제한을 표시합니다. 지원하지 않는 옵션이나 잘못된 인수는 오류로 처리합니다.
- 이전 버전에서 잘못 연결된 `grep -c`와 `grep --color`, `ip -c`와 잘못된 `--count` 별칭을 수정했습니다.
- `grep --color[=WHEN]`은 기본값 `auto`, 명시적 `always`/`never`를 구분하고 터미널 출력에 ANSI 색상을 반영합니다. `grep -c`는 일치하는 줄 수를 출력합니다.
- `ip -c[=WHEN]`을 색상 옵션으로 처리합니다. JSON 모드에서는 색상 옵션을 무시하고, `-p`는 `-j` JSON 출력의 들여쓰기에서만 의미가 있습니다.
- Nmap 옵션 조합에 따라 선택되는 포트 표와 버전 열이 달라지도록 했습니다. `nmap -sV`는 기본 TCP fixture 포트를 선택하고, `nmap -sV -p 80`은 80번 포트만 남깁니다. `-sV`가 없으면 VERSION 열을 표시하지 않습니다.
- `nmap`만 입력하면 사용법을 표시합니다. `-F`는 빠른 100포트 프로필, `-r`은 순차 프로브 순서 표시, `--version-light`/`--version-all`은 버전 강도 2/9로 처리합니다. 모든 결과는 고정 fixture이며 패킷은 전송하지 않습니다.
- Nmap `-sA`, `-sW`, `-sM`, `-sN`, `-sF`, `-sX`를 서로 다른 고정 응답 모델로 분리했습니다.
- `ss` 기본 연결·소켓, `-l` 대기 소켓, `-a` 전체 소켓 표시를 분리했습니다.
- `who -b`/`-r`, `journalctl -p warning`, `curl -I`/`-i`/`-X HEAD`, `df` 단위 옵션, `free` 단위 충돌, `uptime -s` 등의 의미를 테스트와 함께 정리했습니다.
- `fail2ban-client` 도움말 및 읽기 전용 명령 범위를 명확히 했습니다. `status`, `ping`, `version`만 가상 결과를 표시하고 상태 변경 명령은 거부합니다.
- 앱의 실제 명령 처리 함수를 호출하는 `tests/runtime-regression.js`와 소스 회귀 검사 `tests/compatibility-smoke.js`를 유지합니다.

## 프로젝트 구성

| 파일 | 역할 |
|---|---|
| `index.html` | 사이트 진입점 |
| `style.css` | 터미널 및 화면 디자인 |
| `script.js` | 앱 UI, 터미널 입력, 셸·기본 명령 엔진 |
| `engine-v11.js` | 네트워크·시스템 도구의 옵션 파싱 및 합성 출력 엔진 |
| `workflow-v11.js` | 화이트햇 평가 절차와 블랙햇 관점 분석 워크플로우 |
| `AUDIT_REFERENCE.md` | 옵션 의미 검토에 사용한 문서 및 참고 링크 |
| `CHANGELOG.md` | 버전별 변경 내역 |
| `TEST_RESULTS.md` | 현재 테스트 결과 및 제한 사항 |
| `tests/` | Node.js 기반 회귀 테스트 |
| `.nojekyll` | GitHub Pages 정적 파일 설정 |

## 구현 범위

현재 화이트햇·블랙햇 메뉴에는 중복을 제외한 **76개 고유 명령어**가 등록되어 있습니다. 옵션은 각 명령의 학습 목적에 맞춘 부분집합이며, upstream Linux 도구의 전체 옵션 수나 완전한 호환성을 의미하지 않습니다. 같은 짧은 옵션도 명령마다 의미가 다를 수 있으므로 명령별로 해석합니다.

### 대표 동작

| 명령 | 구현된 시뮬레이션 동작 |
|---|---|
| `nmap -O TARGET` | 기본 포트 fixture + OS 탐지 설명. 서비스 버전 열은 `-sV`가 있어야 표시 |
| `nmap -sV -p 80 TARGET` | 지정한 fixture 포트만 표시하고 서비스 버전 출력 |
| `nmap -p- TARGET` | 전체 포트 범위를 선택했다고 표시하지만, 실제로는 등록된 fixture 행만 제공 |
| `nmap -sA/-sW/-sF/-sN/-sX/-sM TARGET` | 각 스캔 유형에 맞춘 고정 응답 상태 모델 표시. 장비·방화벽별 실제 결과와 동일하다고 보장하지 않음 |
| `ip -c[=always\|auto\|never] addr/link show` | 주소/링크 fixture를 색상 모드에 맞춰 표시 |
| `ip -j -p addr show` | 합성 인터페이스 정보를 들여쓰기 JSON으로 표시. `-p` 단독은 일반 출력에 영향을 주지 않음 |
| `ss`, `ss -l`, `ss -a` | 기본 비대기 소켓, 대기 소켓, 전체 소켓 fixture를 구분 |
| `grep -c PATTERN FILE` | 일치하는 줄 수만 표시 |
| `grep --color[=WHEN] PATTERN FILE` | 일치 문자열을 ANSI 색상으로 강조. 생략 시 `auto` |
| `curl -I URL` | HEAD 메서드로 헤더만 표시 |
| `curl -i URL` | 응답 헤더와 본문을 표시 |
| `curl -X HEAD URL` | 사용자 지정 메서드 토큰을 표시. `-I`와 같은 본문 억제 동작이라고 가정하지 않음 |
| `journalctl -p warning` | warning과 더 높은 우선순위의 로그 fixture 선택 |
| `fail2ban-client status [sshd\|nginx-auth]` | 훈련 jail의 읽기 전용 합성 통계 표시 |

옵션 전체 설명은 터미널에서 `help <명령>`을 입력해 확인할 수 있습니다. 예를 들어 `help nmap`, `help ip`, `help grep`, `help fail2ban-client`를 사용할 수 있습니다.

## 학습 경로

### 화이트햇: 승인된 모의해킹 실무 흐름

승인·범위 확인 → 자산 인벤토리 → 네트워크 정보 → 포트·서비스 조사 → 서비스 노출 검토 → 웹 구성 점검 → TLS 점검 → 인증·권한 → 입력 검증 → API 권한/소유권/업무 흐름 → 취약점 분류 → 증거 수집 → 발견 사항 등록 → 개선 계획 → 재점검 → 보고서 작성.

웹 헤더·쿠키·폼·API와 TLS·인증·입력·API 하위 점검은 각각 완료 상태를 따로 가집니다. 한 가지 점검만 완료해도 나머지가 자동 완료되지 않습니다.

### 블랙햇 관점: 시스템 침해 단계와 방어 지표 분석

정찰, 초기 침해 개념, 권한 경계, 지속성 흔적, 명령·통신 채널 지표, 영향 평가 및 로그 상관 분석을 합성 이벤트로 학습합니다. 실제 익스플로잇, 권한 상승, 백도어 설치·은닉·실행, 원격 명령 통신, 계정 탈취 또는 파일 변경은 수행하지 않습니다.

### 가상 백도어 사고 대응

`backdoor-hunt → isolate-host → quarantine-service → rotate-credentials → integrity-check → restore-snapshot → incident-report`

단계별 가상 상태가 완료되어야 다음 단계로 이동합니다. 실제 호스트, 서비스, 인증정보 또는 네트워크 구성은 변경하지 않습니다.

## 터미널 키보드

- `Enter`: 명령 실행
- `Tab`: 명령어/옵션 자동완성
- `↑` / `↓`: 명령 기록 탐색
- `Ctrl + L`: 터미널 출력 지우기
- `help`: 현재 경로의 명령 목록
- `help <명령>` 또는 `man <명령>`: 해당 명령의 구현된 옵션과 제한 사항
- `pwd`, `ls`, `cd`, `cat`, `head`, `tail`, `tree`: 가상 파일 시스템 탐색

## 테스트 방법

Node.js 22 이상이 설치되어 있으면 프로젝트 루트에서 아래 두 검사를 실행합니다.

```bash
node tests/runtime-regression.js
node tests/compatibility-smoke.js
```

`runtime-regression.js`는 브라우저 DOM을 띄우지 않고 실제 앱 명령 함수를 Node.js VM에서 호출합니다. 화이트햇·블랙햇 메뉴 예제 96개를 실행하고, 옵션 사전에 등록된 옵션도 각각 한 번씩 단독 호출해 파싱과 명령 처리 경로를 확인합니다. Nmap은 `-sV`, `-sV -p 80`, `-p 80`, `-F`, `-r`, 버전 강도, 인수 없는 실행의 결과 차이를 별도 검사합니다. `compatibility-smoke.js`는 소스 회귀 조건을 추가로 검사합니다. 두 검사 모두 실제 Linux 도구나 네트워크를 실행하지 않습니다. 테스트 설명은 `tests/README.md`, 결과는 `TEST_RESULTS.md`를 참고하세요.

## GitHub Pages 배포

1. 이 폴더 안의 파일을 GitHub 저장소 최상위(root)에 업로드합니다.
2. 저장소의 **Settings → Pages → Build and deployment**로 이동합니다.
3. **Deploy from a branch**, `main`, `/(root)`를 선택합니다.
4. 배포된 Pages URL로 접속합니다.

Git 예시:

```bash
git init
git add .
git commit -m "Publish HACKHUB LAB v11"
git branch -M main
git remote add origin https://github.com/USERNAME/REPOSITORY.git
git push -u origin main
```

## 정확성의 한계

- 이 프로젝트는 실제 Linux 명령어의 완전한 구현이나 모든 버전과 동일한 출력 엔진이 아닙니다. `help <명령>`에 표시된 명령별 부분집합만 구현합니다. 모든 옵션을 개별 호출하는 테스트는 옵션 파서와 처리 경로를 확인하는 것이며, 모든 옵션 조합의 의미가 검증되었다는 뜻은 아닙니다.
- 실제 명령의 출력은 OS·배포판·커널·프로그램 버전·권한·설정·시점에 따라 달라질 수 있습니다. 시뮬레이터는 고정 fixture로 의미와 일반적인 선택 동작을 연습합니다.
- Nmap 스캔 유형의 상태 모델은 교육용 설명 데이터입니다. 실제 패킷 응답, 방화벽, 운영체제 차이를 측정하지 않습니다.
- 옵션 파서 스모크 테스트는 지원 옵션의 표기·인수 처리 오류를 찾는 테스트이며, 모든 옵션의 완전한 의미 검증을 뜻하지 않습니다. 대표 동작은 별도 회귀 테스트에서 확인합니다.
- 브라우저에서 실제 Chromium 기반 시각·접근성·기기별 테스트를 모두 마친 것은 아닙니다. GitHub Pages 게시 후 대상 브라우저에서 화면과 키보드 동작을 확인해야 합니다.
- 모든 주소, IP, 포트, 사용자, 로그, 프로세스, 파일, HTTP 응답 및 이벤트는 합성 데이터입니다.
### 추가 호환성 회귀 검사 (2026-12-03)

현재 회귀 테스트에는 Nmap TCP+UDP 혼합 결과, lsof -i 선택자, systemctl 상태 조회, ufw 애플리케이션 프로필, iptables 테이블 분리, grep no-match 종료 상태, ip show dev IFACE 필터 사례도 포함됩니다. 최근 CI 기록에서 메뉴 예제 96개와 등록 옵션 408개 단독 테스트 및 추가 사례가 통과했습니다.

이는 합성 데이터 기반 시뮬레이터 내부의 회귀 검사이며, 실제 Linux 도구와의 완전한 기능 동등성이나 모든 옵션 조합을 보증하지 않습니다.


### 추가 호환성 회귀 검사 (2026-12-07)

curl 다중 URL의 정적 fixture 처리, 반복 `-d`, grep context group 및 `-o` 조합, ls 디렉터리 헤더, ip route get 인수 검증도 별도 회귀 검사에 포함됩니다. 옵션 단독 테스트와 전체 조합 테스트는 서로 다릅니다.


추가 제한: `ss` 필터 표현식도 전체 iproute2 문법이 아니라 `state`, `sport`, `dport`, `src`, `dst`와 단순 AND/OR/NOT을 지원하는 교육용 부분집합입니다. 표시는 정적 소켓 fixture에서만 생성됩니다.
