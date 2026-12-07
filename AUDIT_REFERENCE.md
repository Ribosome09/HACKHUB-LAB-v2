# HACKHUB LAB v11 — 전체 오류 재점검 보고서

작성 기준: 2026-12-03  
검사 대상: 제공된 `HACKHUB_LAB_v11` 소스 (`index.html`, `script.js`, `engine-v11.js`, `workflow-v11.js`, `tests/`)  
검사 방식: Node.js VM으로 앱 초기화 후 명령을 직접 호출하고 출력·오류 반환·상태 변화를 확인. 관련 옵션 문법은 각 도구의 공식 매뉴얼과 대조.

> **중요한 구분**: 이 프로젝트는 브라우저 안에서 고정된 합성 데이터만 보여주는 학습용 시뮬레이터다. 실제 Linux 셸, 실제 네트워크, 실제 파일 시스템은 실행하지 않는다. 이 보고서는 v11 소스의 구현 오류와 실제 도구 문법과의 차이를 기록한 것이며, 실제 Linux 시스템에서 실행해 인증한 결과가 아니다.

## 1. 핵심 정정: `nmap -sV`에서 포트가 표시되는 것은 정상

`-sV`는 포트 검색을 끄거나 서비스 이름만 출력하는 옵션이 아니다. 기본 포트 검색을 수행한 뒤 열린 포트에 서비스/버전 탐지를 추가한다. 따라서 `nmap -sV training-target.local`에서 포트 표가 나오는 것 자체는 버그가 아니다.

- `nmap target`: 기본 TCP 포트 검사
- `nmap -sV target`: 기본 포트 검사 + 서비스/버전 탐지
- `nmap -O target`: 기본 포트 검사 + OS 추정
- `nmap -p 80 target`: 지정된 80번 포트만 검사
- `nmap -sL target`: 대상 목록만 출력하고 포트 검사는 수행하지 않음
- `nmap -sn target`: 호스트 검색만 수행하고 포트 표는 만들지 않음

다만 v11의 결과는 실제 Nmap의 전체 기본 포트 데이터가 아니라 저장된 소수의 fixture 행만 보여 준다. 화면에 이 한계가 표시되어 있으므로 이것은 숨겨진 버그라기보다 명시된 시뮬레이션 한계다.

공식 근거: [Nmap Port Specification and Scan Order](https://nmap.org/book/man-port-specification.html), [Nmap Scan Options](https://nmap.org/book/port-scanning-options.html)

## 2. 재현된 기능 오류

### 2.1 Nmap

| ID | 심각도 | 재현 입력 | v11에서 확인된 동작 | 필요한 수정 |
|---|---|---|---|---|
| NM-01 | 높음 | `nmap -sU -sS training-target.local` | “스캔 유형을 하나만 선택” 오류로 거부 | Nmap은 UDP 스캔과 TCP 스캔 유형 하나를 함께 지정할 수 있으므로 조합을 허용하고 TCP/UDP 결과를 구분해야 한다. |
| NM-02 | 높음 | `nmap -p U:53,111,137,T:21-25 target` | `U:` 뒤의 `111,137`이 UDP가 아니라 기본 TCP로 해석됨 | 프로토콜 지정자는 다음 지정자가 나올 때까지 유지해야 한다. |
| NM-03 | 중간 | `nmap -p 0 target` | 1~65535 오류로 거부 | Nmap은 `-p`에서 포트 0을 명시적으로 지정할 수 있다. |
| NM-04 | 중간 | `nmap -p ssh,http target` | 숫자 포트만 허용한다며 거부 | Nmap 서비스 이름 지정 기능을 지원하거나, 미지원임을 사전에 명확하게 거부해야 한다. |
| NM-05 | 중간 | `nmap -p U:53,111,137,T:21-25 target` | 지정자 없는 포트에 직전 프로토콜이 이어지지 않음 | `-p` 프로토콜 지정자 지속 규칙 구현 필요. 시작/끝이 생략된 범위도 현재는 미지원. |
| NM-06 | 중간 | `nmap -sO -p 1,6 target` | `-p` 값을 무시하고 고정 프로토콜 목록 전체 출력 | `-sO`에서는 `-p`가 TCP/UDP 포트가 아니라 IP 프로토콜 번호(0~255)를 지정해야 한다. |
| NM-07 | 낮음 | `nmap -r target` | “표가 오름차순으로 정렬됨”이라고 알리지만 실제 출력은 22, 80, 443, 3306, 8080, 25 순서 | `-r`은 스캔 순서 무작위화를 끄는 옵션이다. 스캔은 시뮬레이션하지 않으면서 출력 표가 정렬되었다고 주장하지 않도록 안내문과 표를 수정해야 한다. |

**Nmap 추가 제한**
- `--top-ports`는 1~1000으로 제한되고, 실제 Nmap `nmap-services` 빈도 데이터가 아니라 fixture에 수동 지정된 rank만 사용한다.
- 기본 포트 표는 1,000개 기본 포트가 아니라 저장된 일부 행만 보여준다. 현재 출력에 이 제한 문구가 있는 것은 적절하지만, 실제 Nmap 출력과 동등하다고 소개해서는 안 된다.
- Nmap의 전체 포트 명칭, wildcard, 생략 범위, 프로토콜 조합을 아직 지원하지 않는다.

공식 근거: [Nmap Port Specification](https://nmap.org/book/man-port-specification.html)는 기본적으로 각 프로토콜에서 가장 흔한 1,000개 포트를 검사하고, 명시적 포트 0, 서비스 이름, 범위, `T:`/`U:` 지정자 지속 규칙, UDP와 TCP 스캔 결합을 설명한다.

### 2.2 iproute2 (`ip`)

| ID | 심각도 | 재현 입력 | v11에서 확인된 동작 | 필요한 수정 |
|---|---|---|---|---|
| IP-01 | 치명적 | `ip -j --color addr show` | `RangeError: Maximum call stack size exceeded`로 앱 실행 중단 | alias를 정규화한 토큰 기준으로 옵션을 제거하거나, 재귀 없이 같은 파싱 결과로 처리해야 한다. |
| IP-02 | 치명적 | `ip -pretty addr show` | `RangeError: Maximum call stack size exceeded`로 앱 실행 중단 | `-pretty` alias도 정확히 제거·정규화해야 한다. |
| IP-03 | 높음 | `ip -j addr show` | JSON 뒤에 `[SIMULATION] ...` 문구가 붙어 stdout 전체가 유효한 JSON이 아님 | JSON 모드에서는 JSON만 반환하고 시뮬레이션 안내는 별도 UI 상태/메타데이터로 분리해야 한다. |
| IP-04 | 높음 | `ip neigh get 192.0.2.1` | 지정한 주소를 조회하지 않고 이웃 테이블 전체 2개 행 출력 | `get ADDR dev DEV` 인수를 검증하고 요청한 항목 하나만 반환해야 한다. `dev` 누락은 오류로 처리해야 한다. |
| IP-05 | 중간 | `ip -j link show` / `ip route show -r -j` | 일부 JSON 경로가 안내 텍스트와 섞임 | 모든 JSON 출력 경로에서 JSON 외 텍스트를 분리해야 한다. |

공식 근거: [iproute2 ip(8)](https://man7.org/linux/man-pages/man8/ip.8.html), [ip-neighbour(8)](https://man7.org/linux/man-pages/man8/ip-neighbour.8.html). `ip neigh get`은 `ip neigh get ADDR dev DEV` 형식으로 특정 주소/장치의 이웃 항목을 조회한다.

### 2.3 ss / netstat

| ID | 심각도 | 재현 입력 | v11에서 확인된 동작 | 필요한 수정 |
|---|---|---|---|---|
| SS-01 | 높음 | `ss state established` | 상태 필터를 적용하지 않고 UDP UNCONN, TCP ESTAB, UNIX ESTAB 등 전체 기본 fixture를 출력 | 지원할 `FILTER` 문법을 파싱하고 해당 상태만 남겨야 한다. |
| SS-02 | 높음 | `ss dport = :443` | 목적지 포트 443 조건을 무시하고 전체 fixture 출력 | `dport`, `sport`, 주소 및 상태 필터를 구현하거나 미지원 문법은 오류로 거부해야 한다. |
| SS-03 | 중간 | `netstat state established` | netstat에서 지원하지 않는 위치 인수를 오류 처리하지 않고 무시 | `netstat`에 없는 필터 구문은 조용히 무시하지 말고 사용법 오류로 처리해야 한다. |
| SS-04 | 낮음 | `ss` | 결과에는 UDP `UNCONN` 행도 있으나 안내문은 “established sockets only”라고 표시 | 기본 선택 설명을 “open non-listening sockets”에 맞게 바꿔야 한다. |

공식 근거: [ss(8) Linux manual](https://man7.org/linux/man-pages/man8/ss.8.html)는 `ss [options] [FILTER]`를 명시하고, 필터의 상태/주소/포트 표현식을 설명한다. 기본 출력은 listening이 아닌 열린 소켓을 표시하며 UDP/UNIX 항목도 포함될 수 있다.

### 2.4 traceroute

| ID | 심각도 | 재현 입력 | v11에서 확인된 동작 | 필요한 수정 |
|---|---|---|---|---|
| TR-01 | 높음 | `traceroute -6 training-target.local` | 헤더 목적지는 `2001:db8::10`인데 모든 hop과 최종 목적지 표시는 IPv4 주소 | IPv6 hop fixture를 별도로 제공하거나, IPv6 경로 fixture가 없으면 임의로 IPv4 hop을 섞지 말고 “IPv6 hop data unavailable”로 처리해야 한다. |

공식 근거: [traceroute(8)](https://man7.org/linux/man-pages/man8/traceroute.8.html)는 `-4`, `-6`이 각각 IPv4/IPv6 traceroute를 강제한다고 설명한다.

### 2.5 curl

| ID | 심각도 | 재현 입력 | v11에서 확인된 동작 | 필요한 수정 |
|---|---|---|---|---|
| CU-01 | 높음 | `curl -s https://training-target.local/unavailable` | 연결 실패 fixture인데 `error=false`, 빈 출력으로 성공 처리 | `-s`는 메시지 표시만 억제한다. 내부 전송 실패 상태/종료 코드는 실패로 유지해야 한다. |
| CU-02 | 중간 | `curl -I https://training-target.local https://localhost` | 첫 URL만 처리하고 두 번째 URL은 조용히 무시 | 다중 URL을 각각 처리하거나, 이 프로필에서 미지원이면 추가 URL을 명시적으로 거부해야 한다. |
| CU-03 | 낮음 | `curl -X GET -d q=x https://training-target.local` | method는 GET이라고 표시하면서 “POST data configured”라고 출력 | 데이터가 POST라는 표현 대신 “request body data configured” 등 실제 method와 일치하는 문구를 사용해야 한다. |

공식 근거: [curl man page](https://curl.se/docs/manpage.html)는 `-s`가 progress/error 메시지를 감추지만 요청한 데이터 출력은 유지한다고 설명하고, `-S`를 함께 쓰면 오류를 다시 표시한다고 설명한다.

### 2.6 grep

| ID | 심각도 | 재현 입력 | v11에서 확인된 동작 | 필요한 수정 |
|---|---|---|---|---|
| GR-01 | 높음 | `grep -e Failed other /var/log/auth.log` | `other`를 파일명이 아니라 두 번째 검색 패턴으로 해석 | `-e`가 사용되면 남은 positional 인수는 파일/경로로 파싱해야 한다. |
| GR-02 | 높음 | `grep -s Failed /does/not/exist` | `error=false`, 빈 출력으로 성공 처리 | `-s`는 오류 메시지만 억제한다. 일반 파일 오류 종료 상태는 오류로 유지해야 한다. |
| GR-03 | 중간 | `grep -C 0 -e legacy-sync -e periodic /var/log/syslog` | 떨어져 있는 매치 그룹 사이의 `--` 구분선을 출력하지 않음 | GNU grep의 context group separator 동작을 구현하거나 옵션 지원 범위를 축소해야 한다. |
| GR-04 | 중간 | `grep`의 복잡한 BRE/ERE | 주석상 제한된 정규식 호환 계층만 제공 | 전체 GNU/POSIX 정규식과 같다고 표시하지 말고 지원 문법을 help에 공개해야 한다. |

공식 근거: [GNU grep manual](https://www.gnu.org/software/grep/manual/grep.html)는 `-e PATTERNS`와 `FILE...`를 구분하고, `-s`는 메시지만 억제하며, 일반 오류 종료 상태는 2라고 설명한다. `-C` 등의 context group separator도 명시한다.

### 2.7 프로세스 / 계정 / 파일 시스템

| ID | 심각도 | 재현 입력 | v11에서 확인된 동작 | 필요한 수정 |
|---|---|---|---|---|
| PS-01 | 중간 | `ps -e --sort=%cpu` | CPU 사용률을 내림차순으로 정렬 | procps `--sort`의 기본 방향은 증가 순서다. 내림차순은 `--sort=-%cpu`처럼 key 앞의 `-`로 지정해야 한다. |
| PS-02 | 중간 | `ps -e --sort=-%cpu` | 유효한 내림차순 키를 “지원하지 않는 sort key”로 거부 | `+`/`-` 방향 접두어를 파싱해야 한다. |
| WH-01 | 낮음 | `who -b -H` | `-H` 헤더가 출력되지 않음 | 부팅 이벤트 전용 경로에서도 heading 옵션을 적용해야 한다. |
| DF-01 | 높음 | `df /home`, `df /run` | 어느 경로를 넣어도 모든 파일 시스템 행 출력 | 인수 경로를 포함하는 파일 시스템만 출력해야 한다. `/home`은 `/`, `/run`은 `/run` mount fixture만 보여줘야 한다. |
| ID-01 | 중간 | `id -n -r -u` | `-n`과 `-r`을 함께 사용할 수 없다며 거부 | `-n`은 이름 표시, `-r`은 real ID 선택이므로 `-u/-g/-G`와 함께 결합 가능해야 한다. |
| SH-01 | 중간 | `cat /etc/hostname /etc/os-release` | 첫 파일만 출력하고 두 번째 파일 무시 | `cat`은 여러 파일을 순서대로 연결해야 한다. |
| SH-02 | 중간 | `head -n 1 file1 file2`, `tail -n 1 file1 file2` | 첫 파일만 처리 | 각 파일을 독립 처리하고 다중 파일 헤더를 출력해야 한다. |
| SH-03 | 중간 | `ls /home/analyst /var/log` | 첫 디렉터리만 출력 | 각 경로의 목록을 별도 섹션으로 출력해야 한다. |
| SH-04 | 낮음 | `cd /var/log /etc` | 오류 없이 첫 경로로 이동하고 나머지 인수 무시 | 셸 `cd`는 단일 경로 인수만 허용한다. 두 경로 이상이면 “too many arguments”로 거부해야 한다. |
| LS-01 | 중간 | `lsof -i@training-target.local` | 유효한 `-i` 주소 표현식을 옵션 오류로 거부 | `-i` 선택자 문법 `[46][protocol][@hostname|hostaddr][:service|port]`를 파싱해야 한다. |

공식 근거: [procps ps(1)](https://man7.org/linux/man-pages/man1/procps.1.html), [who(1)](https://man7.org/linux/man-pages/man1/who.1.html), [GNU df](https://www.gnu.org/software/coreutils/manual/html_node/df-invocation.html), [GNU id](https://manpages.debian.org/unstable/coreutils/id.1.en.html), [GNU cat](https://www.gnu.org/software/coreutils/manual/html_node/cat-invocation.html), [GNU head](https://manpages.debian.org/unstable/coreutils/head.1.en.html), [GNU tail](https://www.gnu.org/software/coreutils/manual/html_node/tail-invocation.html), [lsof(8)](https://man7.org/linux/man-pages/man8/lsof.8.html).

### 2.8 systemctl

| ID | 심각도 | 재현 입력 | v11에서 확인된 동작 | 필요한 수정 |
|---|---|---|---|---|
| SY-01 | 높음 | `systemctl list-unit-files` | unit file STATE를 runtime `active` 값에서 `enabled/static/disabled`로 추정 | unit-file enablement state를 별도 fixture 필드로 관리해야 한다. ActiveState와 enablement state는 별개다. |
| SY-02 | 중간 | `systemctl status nginx` | `nginx`를 찾지 못한다고 오류 | systemd는 suffix가 없는 단위 이름에 기본 `.service` suffix를 붙여 해석할 수 있다. |
| SY-03 | 중간 | `systemctl status sshd.service`, `systemctl status app.socket` | 모든 unit에 `Main PID: 522` 출력 | unit별 실제 fixture PID 또는 Main PID가 없는 unit 상태를 별도로 표시해야 한다. |

공식 근거: [systemctl(1) parameter syntax](https://www.freedesktop.org/software/systemd/man/253/systemctl.html)는 suffix가 생략되면 기본 `.service`를 붙일 수 있다고 설명한다. `list-unit-files`는 `is-enabled`에 따른 unit-file enablement state를 표시하고, `list-units`의 Active/Load/Sub 상태와 구분된다. [systemctl documentation](https://www.freedesktop.org/software/systemd/man/latest/systemctl).

### 2.9 화이트햇 워크플로 자체 명령

| ID | 심각도 | 재현 | 확인된 문제 | 필요한 수정 |
|---|---|---|---|---|
| WF-01 | 높음 | 사전 점검 완료 후 `vuln-review --profile bogus` | 잘못된 profile 값을 거부하지 않고 baseline으로 자동 대체 | `baseline`, `owasp` 외의 값은 즉시 오류로 처리해야 한다. |
| WF-02 | 치명적 | CSP가 missing으로 보고된 `WEB-001`을 등록하고 remediation plan 후 `retest --finding WEB-001 --check headers` | 실제 fixture의 헤더 상태를 바꾸거나 다시 확인하지 않고 무조건 PASS | remediation 결과에 따라 fixture 상태를 변경하고 동일 검사를 다시 실행해야 한다. 현재는 취약점 후보와 재검사 PASS가 모순된다. |
| WF-03 | 중간 | `evidence-collect --finding WEB-001 --source logs` | finding별 기대 증거 source와 불일치해도 기록 허용 | 증거 종류가 finding을 뒷받침하는지 검사하거나 “보조 자료”로 구분해야 한다. |

주의: 이 워크플로 명령(`scope-check`, `asset-inventory`, `web-audit`, `retest` 등)은 Linux 기본 도구가 아니라 HACKHUB 전용 명령이다. 따라서 자체 명세에 따라 검증해야 한다.

## 3. 기계 판독 출력 형식 오류

다음 명령은 JSON/CSV/짧은 출력 형식을 요청했지만 결과 뒤에 `[SIMULATION]` 또는 `[PASS]` 설명문을 같은 출력에 붙인다. 따라서 전체 stdout을 JSON/CSV로 파싱할 수 없다.

| 명령 | 재현 예시 | 현재 문제 |
|---|---|---|
| ip | `ip -j addr show` | JSON 배열 뒤 시뮬레이션 문장 추가 |
| ip route | `ip route show -r -j` | JSON 배열 뒤 설명문 추가 |
| journalctl | `journalctl -o json -n 2` | JSON object stream 뒤 안내 문구 추가 |
| journalctl | `journalctl -o cat -n 2` | message-only 출력 뒤 안내 문구 추가 |
| dig | `dig training-target.local A +short` | 짧은 답 뒤 안내 문구 추가 |
| asset-inventory | `asset-inventory --scope approved --format json` | JSON 배열 뒤 시뮬레이션 설명 추가 |
| asset-inventory | `asset-inventory --scope approved --format csv` | CSV 레코드 뒤 시뮬레이션 설명 추가 |
| report | `report --format json` | JSON 객체 뒤 PASS 문구 추가 |
| timeline | `timeline --last 24h --source system --format json` | JSON 배열 뒤 이벤트 요약 문구 추가 |
| system-map | `system-map --detail --format json` | JSON 객체 뒤 설명 문구 추가 |

**해결 원칙**: 기계 출력은 stdout에 데이터만 기록하고, 안내·상태 설명은 별도 터미널 UI 메타 영역이나 stderr 영역에 표시해야 한다. 가상 터미널에서도 “데이터 본문”과 “시뮬레이터 안내”를 별도 채널로 유지해야 한다.

## 4. 테스트 기록 정정 및 회귀 검사 범위

이 문서의 초기 기록에는 `node tests/run-all.js`와 7개 테스트 스위트가 있다고 적혀 있었지만, 2026-12-03 저장소를 다시 확인한 결과 해당 파일은 존재하지 않았다. 이 테스트 실행 안내는 잘못된 기록이므로 정정한다.

현재 저장소 테스트는 다음 두 종류다.

1. `tests/compatibility-smoke.js`: JavaScript 소스와 선택된 회귀 조건을 검사한다. 실제 명령 결과를 모두 실행해 비교하는 테스트는 아니다.
2. `tests/runtime-regression.js`: 브라우저 DOM 렌더링은 건너뛰되 앱의 실제 `runSimulatedCommand` 함수를 Node.js VM 안에서 호출해 화이트햇·블랙햇 메뉴 예제를 실행한다. 등록 명령이 누락된 처리기로 빠지는지와 주요 출력·오류 동작을 검사한다.

두 테스트 모두 실제 Linux·Nmap·curl·iproute2 또는 실제 네트워크에 접속하지 않는다. 또한 이 테스트만으로 모든 지원 옵션 조합과 실제 브라우저 UI가 검증되는 것은 아니다.


## 5. 우선순위별 수정 계획

### P0 — 즉시 수정
- `ip -j --color`, `ip -pretty`의 무한 재귀 제거
- `retest`가 고정 PASS를 반환하지 않도록 실제 fixture 상태 기반으로 변경
- 모든 JSON/CSV 출력의 stdout 오염 제거

### P1 — 핵심 기능 정확도
- Nmap TCP+UDP 스캔 조합, `-p` protocol qualifier 지속 규칙, port 0, 이름/범위, `-sO -p` 지원
- `ss` filter expression 적용, 미지원 netstat 인수는 오류
- IPv6 traceroute의 IPv6 hop fixture 제공
- curl silent 실패 상태, 다중 URL, method/body 메타데이터 수정
- grep의 `-e` 패턴과 파일 위치 인수 구분, `-s` 오류 상태, context separator 수정
- `df` 경로별 파일 시스템 선택, `ps --sort`, `id -nr`, `who -H` 수정

### P2 — 셸·시스템 명령 완성도
- cat/head/tail/ls 다중 경로 처리, cd 인수 검사
- lsof `-i@host` 주소 문법
- systemctl unit-file state, abbreviated unit, unit별 Main PID 분리
- workflow profile/source validation

### P3 — 실제 도구와 차이가 있는 부분을 명확히 표시
- Nmap 기본 top-1000 및 top-ports frequency data
- ping continuous mode / timing behavior
- traceroute fixture hop coverage
- GNU grep 정규식 범위
- 각 도구의 버전·배포판 별 차이

## 6. 검사 결과의 정확한 범위

이 보고서는 저장소 코드와 등록된 명령 목록을 기준으로 차이점을 조사한다. 모든 가능한 명령·옵션 조합이나 실제 Linux 배포판 전부를 테스트한 결과는 아니다.

현재 재현 가능한 자동 검사 명령:

```bash
node --check script.js
node --check engine-v11.js
node --check workflow-v11.js
node --check tests/runtime-regression.js
node --check tests/compatibility-smoke.js
node tests/runtime-regression.js
node tests/compatibility-smoke.js
```

실제 실행 결과는 GitHub Actions 실행 기록으로 확인한다. PASS는 위 테스트의 범위 안에서 통과했다는 뜻이며, 실제 도구와의 완전한 동등성이나 모든 오류가 없다는 보증은 아니다.


## 7. 공식 참고 문서

- [Nmap Port Specification and Scan Order](https://nmap.org/book/man-port-specification.html)
- [Nmap Scan Options](https://nmap.org/book/port-scanning-options.html)
- [iproute2 ip(8)](https://man7.org/linux/man-pages/man8/ip.8.html)
- [ip-neighbour(8)](https://man7.org/linux/man-pages/man8/ip-neighbour.8.html)
- [ss(8)](https://man7.org/linux/man-pages/man8/ss.8.html)
- [traceroute(8)](https://man7.org/linux/man-pages/man8/traceroute.8.html)
- [curl man page](https://curl.se/docs/manpage.html)
- [GNU grep manual](https://www.gnu.org/software/grep/manual/grep.html)
- [procps ps(1)](https://man7.org/linux/man-pages/man1/procps.1.html)
- [who(1)](https://man7.org/linux/man-pages/man1/who.1.html)
- [GNU df](https://www.gnu.org/software/coreutils/manual/html_node/df-invocation.html)
- [GNU id](https://manpages.debian.org/unstable/coreutils/id.1.en.html)
- [GNU cat](https://www.gnu.org/software/coreutils/manual/html_node/cat-invocation.html)
- [GNU head](https://manpages.debian.org/unstable/coreutils/head.1.en.html)
- [GNU tail](https://www.gnu.org/software/coreutils/manual/html_node/tail-invocation.html)
- [lsof(8)](https://man7.org/linux/man-pages/man8/lsof.8.html)
- [systemctl(1)](https://www.freedesktop.org/software/systemd/man/latest/systemctl)

---

## 8. 2026-12-03 후속 수정 반영 결과

아래 항목은 위의 과거 재현표에서 지적된 문제를 기준으로 후속 수정했다. 기존 재현표는 수정 전 기록이므로 삭제하지 않고, 현재 상태를 이 절에서 정정한다.

### 수정 반영

| 이전 ID | 후속 수정 |
|---|---|
| NM-01 | TCP와 UDP의 합성 스캔 조합을 허용하고 결과 프로토콜을 구분 |
| NM-02 | `-p`의 `T:` / `U:` 지정자가 다음 지정자까지 유지되도록 수정 |
| NM-03 | 명시 포트 0 허용 |
| NM-04 | 제한된 서비스 이름 매핑 추가 |
| NM-06 | `-sO -p`에서 IP 프로토콜 번호 목록·범위 선택 |
| NM-07 | `-r` 출력 표를 포트 번호 오름차순으로 정렬 |
| IP-01 / IP-02 | `ip` 옵션 처리의 재귀 재파싱 제거 |
| IP-03 / IP-05 | iproute2 JSON 경로에서 설명 문구를 데이터 출력과 분리 |
| IP-04 | `ip neigh get ADDRESS dev DEVICE`의 단일 항목 선택 |
| SS-01 / SS-02 | `ss state`, `dport`, `sport` 필터 처리 |
| SS-03 | `netstat`의 알 수 없는 위치 인수를 오류로 처리 |
| TR-01 | IPv6 전용 경유지 fixture 출력 |
| CU-01 | `curl -s`에서도 전송 실패 상태 유지 |
| CU-02 | 허용된 로컬 fixture URL의 다중 URL 순차 처리를 추가(실제 요청 없음) |
| CU-03 | 요청 메서드와 본문 안내 문구 일치 |
| GR-01 / GR-02 | `grep -e`와 파일 인수 분리, `-s`의 오류 상태 유지 |
| GR-03 | context 옵션을 지정한 검색 결과 사이에 그룹 구분선 표시 |
| PS-01 / PS-02 | `ps --sort`의 기본 오름차순과 `-` 내림차순 지원 |
| WH-01 | `who -b -H` 이벤트 전용 출력에도 헤더 표시 |
| DF-01 | `df`의 여러 경로 인수를 각각 파일시스템 fixture에 매핑 |
| ID-01 | `id -n -r -u` 조합 거부 제거 |
| SH-01 / SH-02 | `cat`, `head`, `tail`의 여러 파일 인수 처리 |
| SH-03 | `ls`의 여러 디렉터리 인수 처리 |
| SH-04 | `cd`의 추가 위치 인수 거부 |
| LS-01 | `lsof -i@host` 형태의 붙여 쓴 선택자 정규화 |
| SY-01 | systemd unit-file enablement 상태를 runtime active 상태와 분리 |
| SY-02 | `systemctl status`와 `show`에서 생략된 `.service` suffix 처리 |
| SY-03 | unit별 Main PID fixture를 구분하고 PID가 없는 항목은 생략 |
| WF-01 | `vuln-review --profile` 허용 값 검증 |
| WF-02 | 재점검을 실제 해결로 표시하지 않고 `fixture-passed`로 분리 |
| WF-03 | finding별 기대 증거 source와 다른 source 입력 거부 |

### 기계 판독 출력

JSON/CSV/짧은 출력 경로의 후행 안내 문구를 제거하거나 별도 반환하도록 수정했다. 적용 범위에는 iproute2 JSON, journalctl JSON/cat, dig +short, asset-inventory JSON/CSV, report JSON, timeline JSON, system-map JSON 및 HACKHUB 워크플로 report JSON이 포함된다.

### 아직 실제 도구와 같지 않은 부분

- Nmap은 여전히 저장된 소수의 합성 포트·서비스 데이터만 표시한다. 실제 기본 top-1000 포트 데이터베이스나 실시간 프로브를 수행하지 않는다.
- Nmap 서비스 이름·포트 범위·스캔 조합은 제한된 호환 프로필이다. 모든 Nmap 옵션과 wildcard·생략 범위까지 구현한 것은 아니다.
- iproute2, ss, netstat, traceroute, curl, dig, grep, ps, systemctl, lsof는 실제 OS/커널/프로세스/네트워크를 조회하지 않는다.
- GNU grep 정규식은 제한된 BRE/ERE 호환 계층이며 전체 POSIX/GNU 정규식 엔진과 같지 않다.
- `curl` 다중 URL은 허용된 훈련 호스트의 정적 fixture에 한정해 처리한다. 일반 인터넷 주소나 실제 HTTP 연결은 여전히 지원하지 않는다.
- 읽기 전용 정책상 서비스 시작·중지, 방화벽 변경, 실제 계정·파일·네트워크 변경은 수행하지 않는다.
- 모바일 실제 기기에서 터미널 키보드, 스크롤, 접근성, 레이아웃을 직접 검증한 것은 아니다.

### 후속 검증 범위

GitHub Actions에서 JavaScript 문법 검사와 `tests/compatibility-smoke.js` 회귀 검사가 통과했다. 이 검사는 소스 수준의 회귀 확인이며, 실제 Linux 도구와의 전체 기능 동등성 또는 브라우저 E2E 테스트를 의미하지 않는다.


## 9. 2026-12-03 전체 메뉴·주소 일관성 후속 수정

- 브라우저 환경에서 `192.168.0.1~254`를 무작위 생성하던 LAB_IP를 문서·테스트용 주소 `192.0.2.10`으로 고정했다. Nmap, ping, traceroute, DNS fixture, 자산 점검, 보고서가 하나의 훈련 대상을 가리키도록 한다.
- 실제 사설 LAN 장치 주소처럼 보이는 무작위 표적 생성은 제거했다. 네트워크 연결이나 패킷 전송 기능을 추가하지 않았다.
- README의 존재하지 않는 `tests/run-all.js` 실행 안내와 과거 명령/옵션 개수 표기를 바로잡았다.
- `tests/runtime-regression.js`를 추가해 화이트햇·블랙햇 메뉴에 등록된 명령 예제를 실제 앱 명령 실행 함수에 전달한다. 메뉴 예제의 처리기 연결, 대상 주소 일관성, JSON·짧은 출력, 주요 오류 상태를 검증한다.
- GitHub Actions에서 runtime 회귀 검사와 기존 source smoke 검사를 모두 실행하도록 변경했다.
- 이 검사는 메뉴 예제 중심의 런타임 회귀 검사다. 전체 옵션 조합, 실제 Linux 실행, 실제 네트워크, 모바일/브라우저 E2E 검증은 별도 범위다.


## 10. 2026-12-03 옵션 차이별 회귀 검사 확장

### Nmap 동작 정리

- `nmap`처럼 대상 없이 실행한 경우 대상 인수 오류 대신 Nmap 사용법을 표시한다.
- `-sV`는 기본 포트 선택 결과에서 열린 fixture 서비스의 버전 열을 추가한다.
- `-sV -p 80`은 명시한 80/tcp 행만 남기고 해당 fixture의 버전 정보를 표시한다.
- `-p 80`은 80/tcp만 선택하지만 버전 탐지를 요청하지 않으므로 VERSION 열과 버전 문자열을 표시하지 않는다.
- `-F`는 빠른 100포트 선택 프로필로 처리하고, `--top-ports`의 입력 범위를 늘려 실제 Nmap의 임의 양수 선택 동작에 더 가깝게 했다.
- 결과 표는 포트 번호 기준으로 정렬하며, `-r`은 결과 행 재정렬이 아니라 순차 프로브 순서 요청임을 별도 메타데이터로 표시한다.
- 버전 강도 기본값 7, `--version-light` 값 2, `--version-all` 값 9를 명시한다.

### 자동 검사 확장

`tests/runtime-regression.js`가 96개 메뉴 명령 예제를 실행하고, `OPTION_CATALOG`에 현재 등록된 각 옵션을 개별로 구성해 앱의 실제 명령 함수에 전달한다. Nmap 조합별 결과도 별도 비교한다. 이 검사는 등록 옵션의 파싱과 처리기 연결을 점검하지만 모든 옵션 조합의 완전한 의미 검증은 아니다.

### 남은 제한

Nmap의 기본 top-1000 포트 목록과 포트 빈도, 모든 서비스 명칭·와일드카드·생략 범위, 서비스 프로브 매칭 DB는 실제 Nmap 데이터베이스와 같지 않다. 현재 대상은 문서용 주소 `192.0.2.10`이며, Nmap 출력의 포트·서비스·버전 값은 학습용 fixture다. 실제 네트워크 패킷이나 외부 서버의 결과를 가져오지 않는다.

## 11. 2026-12-03 v12 호환성 수정 브랜치

### 반영한 수정

- **Nmap:** TCP+UDP를 함께 선택할 때 TCP ACK/Window/FIN 계열 상태 해석을 TCP 행에만 적용하고 UDP fixture 결과는 보존한다.
- **lsof:** 결합형 및 분리형 -i 선택자를 직접 파싱한다. 프로토콜, 주소 계열, 호스트, 포트 조건을 fixture 행에 적용한다.
- **systemctl:** is-active, is-failed, is-enabled을 별도 처리하고 list-unit-files --state는 UnitFileState에 필터링한다.
- **ufw:** app list와 app info의 읽기 전용 fixture를 제공하고 변경 명령은 거부한다.
- **grep:** no-match는 종료 상태 1에 해당하는 오류 플래그로 구분하고, -c는 0을 출력하며, -q는 일치가 있으면 파일 오류가 함께 있어도 성공으로 처리한다.
- **ip:** address/link의 show dev IFACE 필터를 적용하고, address/link의 잘못된 get 동작을 거부한다.
- **테스트:** 새 동작을 runtime-regression.js와 compatibility-smoke.js에 반영했다.

### 최신 자동 검사

GitHub Actions의 validate 작업에서 JavaScript 구문 검사, 메뉴 예제 96개, 등록 옵션 408개 단독 실행, 도구별 추가 회귀 검사, source smoke 검사가 통과했다.

### 아직 완전히 같지 않은 부분

- HACKHUB은 실행 파일이 아니라 고정 fixture를 출력하는 브라우저 시뮬레이터다. 실제 Nmap/Linux/curl/ss 등을 대체하지 않는다.
- Nmap의 기본 top-1000 데이터, 서비스 탐지 DB, 포트 이름 wildcard 및 모든 포트 표현식은 구현된 부분집합만 제공한다.
- ip, ss, netstat, traceroute, DNS, HTTP, 로그, 프로세스, systemd, firewall 결과는 실제 호스트에서 수집되지 않는다.
- grep의 BRE/ERE는 제한된 호환 계층이며 GNU grep 정규식 엔진 전체와 같지 않다.
- 미지원 옵션 조합은 실제 프로그램처럼 동작한다고 가장하지 않고, 향후 명시적으로 오류 처리하거나 help에 지원 범위를 표시해야 한다.
- 모바일·브라우저 UI E2E 및 실제 Linux 배포판별 비교 테스트는 아직 수행하지 않았다.


## 12. 2026-12-07 후속 호환성 수정

| 영역 | 수정 |
|---|---|
| Nmap `-p` | 명시 포트 0, 생략 범위 양 끝, 저장된 서비스 이름 wildcard |
| Nmap `--exclude-ports` | TCP/UDP qualifier 지속 규칙 |
| Nmap `-sU` | UDP-only 결과에서 TCP fixture가 출력되지 않도록 필터링 |
| Nmap `-sO` | 프로토콜 번호 및 제외 번호/범위 처리 |
| lsof `-i` | 대괄호 IPv6 주소, 서비스 이름, 여러 `-i` 선택자 |
| systemctl | is-active/is-failed/is-enabled 성공 판정 및 --quiet |
| ip neigh | get ADDRESS dev DEVICE 외 추가 인수 거부 |
| ss | 기본 선택 설명과 fixture 결과 일치 |
| workflow | fixture-passed 재점검 상태 집계 |

Nmap wildcard는 프로젝트의 작은 서비스 fixture에만 적용된다. lsof는 실제 프로세스/소켓을 조회하지 않으며 저장된 주소만 필터링한다. systemctl은 실제 unit 상태를 확인하지 않는다. 자동 테스트의 통과가 실제 도구와 완전히 동일함을 보증하지 않는다.


## 13. 2026-12-07 추가 점검 및 수정

| 영역 | 추가 수정 |
|---|---|
| curl 다중 URL | 허용된 training hostname의 정적 fixture URL을 순서대로 처리하고, 기본 종료 상태는 마지막 전송 결과를 따르도록 모델링 |
| curl 인수 | URL 외의 불명확한 위치 인수는 조용히 무시하지 않고 오류 처리 |
| grep 문맥 | 첫 결과 앞에 잘못된 `--`가 출력되지 않도록 수정하고, 분리된 문맥 그룹 사이에만 구분선 출력 |
| grep `-o` | only-matching 모드에서는 앞뒤 문맥 옵션을 무시해 일치 부분만 출력 |
| grep `-f` | 빈 패턴 줄과 빈 패턴 파일을 구분해 GNU grep의 빈 패턴 의미에 더 가깝게 수정 |
| ls | 단일 디렉터리 인수는 헤더 없이 목록을 출력하고, 복수 인수 또는 재귀 모드에서 경로 헤더 표시 |
| ip route get | 이 fixture가 지원하지 않는 추가 selector를 오류로 거부 |

### 추가 회귀 검사

- curl 반복 `-d` / `-G`, 다중 URL 순서, 마지막 transfer의 상태, 잘못된 추가 위치 인수
- grep `-e`, `-f`, 첫 context separator, 비연속 context group, `-o`와 context 조합
- ls 단일·복수·재귀 디렉터리 출력 형태
- ip route get의 정상 대상 및 불필요한 trailing selector 거부

다중 URL 지원은 HTTP 요청을 보내지 않는다. 각 URL은 허용된 훈련 호스트와 고정 응답 fixture만 사용한다. 이 브라우저 시뮬레이터가 실제 curl 또는 Linux 명령을 대체한다는 뜻은 아니다.


## 14. 2026-12-07 ss 필터 표현식 보완

- `ss`의 fixture 조회 필터에 `state`, `sport`, `dport`, `src`, `dst` 조건을 추가했다.
- 인접 조건은 AND, 명시적인 `or`는 OR 그룹, `not`은 다음 조건의 부정으로 처리한다.
- 포트 비교는 `=`, `==`, `!=`, `<`, `<=`, `>`, `>=` 및 ssh/http/https/domain 같은 일부 서비스 별칭을 지원한다.
- 괄호를 포함한 전체 iproute2 filter grammar, 모든 상태/selector/연산자는 아직 구현하지 않았다. 지원하지 않는 표현식은 조용히 무시하지 않고 오류로 처리한다.
- 필터는 정적 SOCKETS fixture만 대상으로 하며 실제 커널 소켓이나 프로세스는 조회하지 않는다.
