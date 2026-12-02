# HACKHUB LAB v9 — 명령어·옵션·출력 동작 검증 보고서

**검증 기준일:** 2026-11-30  
**검증 대상:** 업로드된 `hackhub_lab_v9.md` 전체(350줄)  
**검증 범위:** 문서에 실제로 적힌 모든 표준 명령어와 옵션, 출력 예시, HACKHUB 전용 명령어의 성격  
**중요:** 이 보고서는 문서의 기능·문법을 공식 매뉴얼과 대조한 결과다. 실제 대상에 명령을 실행하거나 네트워크 요청을 전송한 테스트 보고서는 아니다.

---

## 0. 최종 판정

현재 v9 가이드는 **실제 명령어의 설명을 참고한 교육용 초안**으로는 쓸 수 있지만, 제목처럼 “모든 옵션과 실제 출력이 완벽히 동일한 가이드”라고 볼 수는 없다.

- 문서에 적힌 표준 명령어의 옵션 중 상당수는 실제로 존재한다.
- 그러나 옵션의 효과가 출력에 반영되는 방식, 옵션 간 조합, 필수 인수, 기본 동작, 출력 형식에 보완이 필요하다.
- 일부 설명은 틀렸다기보다 지나치게 단순화되어 있다. 예를 들어 `ip -a`는 유효하지만 모든 하위 명령에서 언제나 똑같이 “전체 목록”을 뜻하지 않는다.
- `history`, `date`, `cd`, `pwd` 등은 문서에서 옵션이 없다고 적었거나 전혀 설명하지 않았지만 실제 셸/도구에는 옵션이 있다.
- `fingerprint`, `webobserve`, `scope-check`, `backdoor-hunt` 등은 Linux 표준 명령이 아니라 HACKHUB에서 직접 정의한 가상 명령이다. 인터넷에서 실제 Linux 옵션과 일대일로 대조할 대상이 아니다.
- 실제 출력은 Linux 배포판, 명령어 버전, 커널, 권한, 설치 패키지, 로케일, 장치·프로세스 상태, DNS/네트워크 상태에 따라 달라진다. 따라서 브라우저 시뮬레이터가 실제 환경의 출력 문자를 그대로 보장할 수는 없다. 대신 **문법·옵션의 의미·표시 항목·필터링 결과**를 동일한 규칙으로 재현할 수 있다.

### 판정 기호

| 표시 | 의미 |
|---|---|
| ✅ 맞음 | 해당 옵션과 기본 의미가 공식 문서에 부합 |
| 🟡 조건부 | 맞지만 인수, 조합, 명령어 버전, 권한 또는 하위 명령에 따라 달라짐 |
| 🟠 불완전 | 적힌 부분은 맞지만, 문서가 전체 옵션이라고 주장하기에는 빠진 내용이 있음 |
| 🔴 수정 필요 | 설명이나 예상 출력이 실제 기본 동작과 다름 |
| 🧩 HACKHUB 전용 | OS 표준 명령이 아닌 자체 시뮬레이션 명령 |

---

# 1. 네트워크 및 자산 조사 명령

## 1.1 Nmap

**전체 판정: 🟡 옵션 자체는 대체로 유효. 다만 기본 동작과 기능 간 경계를 정확히 재현해야 한다.**

Nmap의 기본 형식은 `nmap [scan type] [options] target`이다. 대상(target)이 빠지면 실제 Nmap은 스캔을 시작하지 않고 사용법/오류를 출력한다. 브라우저 터미널도 이를 검사해야 한다.

### 호스트 검색·스캔 종류

| 문서의 옵션 | 실제 의미 | 시뮬레이터에서 반드시 달라져야 하는 결과 |
|---|---|---|
| `-sL` | List Scan. 지정된 대상 목록을 나열한다. 대상 호스트에 포트 스캔 패킷을 보내지 않는다. 기본 설정에서는 역방향 DNS 이름 조회가 발생할 수 있다. | 포트 표를 생성하지 말고 대상 목록만 출력한다. “실제 패킷 전송 없음”과 “DNS 이름 조회 가능”을 구분한다. |
| `-sn` | 호스트 검색만 수행하고 포트 스캔은 하지 않는다. | 호스트의 응답/상태 요약은 출력할 수 있지만 PORT/SERVICE 표는 출력하지 않는다. |
| `-Pn` | 호스트 검색 단계를 생략하고 지정 대상이 살아 있다고 간주해 요청된 후속 스캔을 시도한다. 포트 스캔을 생략하는 옵션이 아니다. | 뒤에 지정된 포트/버전/OS 작업은 유지한다. `-Pn`만으로 포트 스캔이 없어지는 것으로 처리하면 틀리다. |
| `-sS` | TCP SYN scan 방식. | TCP 스캔 방식 메타데이터가 SYN 방식으로 표시되어야 한다. |
| `-sT` | TCP Connect scan 방식. | TCP 연결 방식으로 구분한다. |
| `-sU` | UDP 포트 스캔 방식. | 결과 프로토콜이 UDP여야 한다. TCP 포트 행을 그대로 재사용하면 안 된다. |
| `-sA` | TCP ACK scan. 포트가 열렸는지 직접 확인하는 일반 SYN 스캔과 목적/상태 판정이 다르다. | `open`을 일반적인 결과처럼 임의 출력하지 말고, filtered/unfiltered 등 해당 방식의 상태 해석을 구분한다. |
| `-sW` | TCP Window scan. ACK 계열의 응답 분석 방식이며 운영체제·스택에 따라 결과가 달라질 수 있다. | `-sA`와 같은 결과를 무조건 복사하지 않는다. |
| `-sM` | TCP Maimon scan. | 다른 스캔 방식과 구분된 유형으로 기록한다. 결과는 운영체제/방화벽에 종속된다. |
| `-sN` | TCP Null scan. | 스캔 유형과 가능한 상태를 별도로 표시한다. |
| `-sF` | TCP FIN scan. | FIN 방식으로 분류한다. |
| `-sX` | TCP Xmas scan. | Xmas 방식으로 분류한다. |
| `-sO` | IP protocol scan. TCP/UDP 포트 번호 스캔이 아니라 IP 프로토콜 번호를 조사한다. | 일반 `PORT STATE SERVICE` 표를 만들어내면 안 된다. IP 프로토콜 표/결과로 구분한다. |

**시뮬레이터 안전 기준:** 위의 스캔 방식은 문법과 관측 결과를 학습하는 가상 데이터로만 처리한다. 외부 IP에 패킷을 보내거나 방화벽 회피·실제 정찰을 실행하지 않는다.

### 버전·OS·스크립트·포트 옵션

| 문서의 옵션 | 실제 의미 | 예상 출력의 규칙 |
|---|---|---|
| `-sV` | 열려 있는 포트에 서비스/버전 탐지 프로브를 적용한다. `-sV` 자체가 포트 범위를 지정하지는 않는다. 포트 스캔이 기본 또는 별도 지정으로 수행되고, 발견된 서비스에 대해 버전 탐지가 추가된다. | 서비스명만 있는 일반 포트 표와 구분해 `VERSION` 열/서비스 제품·버전 정보를 추가한다. 버전이 식별되지 않으면 `unknown` 또는 식별 실패를 표시한다. |
| `-O` | OS 탐지. 서비스 버전 탐지가 아니다. 운영체제 지문을 추정한다. | OS guess / confidence / inconclusive 같은 OS 진단 영역만 추가한다. `VERSION` 열을 추가하는 근거로 쓰면 안 된다. |
| `-sC` | 기본 NSE 스크립트 세트를 실행하는 스크립트 스캔의 축약형이다. 단순히 “스크립트 기능 설명”을 출력하는 옵션이 아니다. | 가상 스크립트 결과 영역을 별도 추가한다. 기본 포트 행 또는 OS 추정값과 혼합하지 않는다. 실제 NSE 코드는 실행하지 않는다. |
| `-A` | 종합 스캔 옵션. 현재 문서화된 구성은 `-O`, `-sV`, `-sC`, `--traceroute`를 포함한다. | OS, 서비스 버전, 스크립트, 경로 관찰 섹션을 각각 추가한다. `-p-`나 `-T4`까지 자동으로 켜지는 것은 아니다. |
| `-p <ports>` | 지정한 포트만 스캔한다. | 지정된 숫자/범위/프로토콜만 결과에 남긴다. 다른 포트를 함께 출력하면 오류다. |
| `-p-` | 일반 TCP 스캔 문맥에서 포트 1–65535 전체 범위를 지정한다. | 모든 포트에 대한 결과 데이터가 있다는 뜻은 아니다. 가상 데이터셋에 결과가 없으면 “결과 없음/미확인”으로 표시하고 임의로 열린 포트를 만들지 않는다. |
| `-F` | Fast scan. 일반 기본 스캔보다 적은 포트를 선택한다. 일반적인 Nmap 서비스 빈도 데이터베이스에서는 보통 상위 100개 포트로 줄이며 기본 스캔은 일반적으로 상위 1,000 TCP 포트를 사용한다. 실제 범위는 데이터베이스/프로토콜에 영향받는다. | 기본 포트 셋보다 축소된 별도 fixture를 사용한다. 전체 포트 또는 `-p-`와 같은 결과가 되면 안 된다. |
| `-r` | 포트 순서를 무작위화하지 않고 오름차순으로 조사한다. | 결과 목록의 정렬/실행 순서만 바뀐다. 포트 상태 자체를 바꾸면 안 된다. |
| `--top-ports <COUNT>` | Nmap 서비스 빈도 DB에서 가장 흔한 지정 개수의 포트를 선택한다. | COUNT개 이하의 선정 포트만 다룬다. 고정된 임의 숫자와 동일하다고 가정하지 않는다. |
| `--exclude-ports <PORTS>` | 지정 포트를 스캔에서 제외한다. | 나머지 선택 포트는 유지하고, 제외된 포트는 결과에서 제외한다. |
| `-n` | DNS 이름 해석을 하지 않는다. | 호스트/포트 숫자 표현을 유지하고 역방향 DNS 이름을 표시하지 않는다. |
| `-R` | 모든 대상에 대해 DNS 이름 해석을 강제한다. | 이름이 확인된 fixture에서만 이름을 붙인다. 이름 정보가 없는 경우에는 임의 이름을 만들지 않는다. |
| `-4`, `-6` | IPv4 또는 IPv6 사용을 지정한다. | 대상 주소 패밀리와 결과 주소 형식이 선택한 버전과 맞아야 한다. |
| `-v`, `-vv` | 출력 상세도를 높인다. `-vv`는 더 높은 verbosity다. | 상세 로그/요약 라인이 증가하되 스캔 종류·결과 상태 자체를 바꾸면 안 된다. |
| `-d` | 디버깅 상세도. 반복 사용으로 상세도가 높아질 수 있다. | 내부 설명/진단 로그가 추가된다. 스캔 결과 자체의 의미를 바꾸면 안 된다. |
| `-T0`–`-T5` | 타이밍 템플릿. 탐지 방식 자체가 아니라 지연·속도·타임아웃 정책을 조절한다. | 시뮬레이터에서는 사용한 타이밍 프로필을 표기할 수 있다. fixture의 포트 상태를 바꾸면 안 된다. |
| `--open` | `open`뿐 아니라 경우에 따라 `open|filtered`, `unfiltered` 상태도 포함해 “열림 가능성 있는” 항목만 남긴다. | `closed`, `filtered`, `closed|filtered` 등은 표시하지 않는다. 단순히 open 상태만 필터한다고 설명하면 불완전하다. |
| `--reason` | 각 포트/호스트 상태가 그렇게 판정된 이유를 표시한다. | `syn-ack`, `reset`, `no-response` 등 근거 필드를 추가한다. 값은 실제 캡처가 아니라 합성 근거임을 표시한다. |
| `--packet-trace` | 송수신 패킷의 요약을 표시한다. | 실제 패킷을 보낸 것처럼 연출하면 안 된다. 시뮬레이터에서는 `[SIMULATED TRACE]` 라벨과 가상 이벤트만 출력한다. |
| `--traceroute` | 대상까지 경로 추적 결과를 추가한다. | hop 목록을 별도 출력하고, 가상 hop임을 표시한다. |
| `--osscan-guess` | 완벽한 OS 일치가 없을 때 OS 근사 추정을 더 적극적으로 표시한다. | OS 후보/신뢰도 영역만 변경한다. 서비스 버전·포트 범위에 영향 주면 안 된다. |
| `--version-intensity 0–9` | `-sV` 버전 탐지 프로브 강도를 지정한다. | `-sV`가 없으면 버전 탐지 결과를 만든 근거로 쓰지 않는다. 강도 숫자는 식별 가능성·탐지 상세도와 연동한다. |

### Nmap 가이드의 핵심 수정 사항

1. `nmap -O 대상`에서 기본 포트 표가 나오는 것은 실제 동작과 양립한다. `-O`는 기본 포트 스캔을 대체하지 않고 OS 탐지를 추가한다. 다만 그 결과만으로 서비스 버전 미션을 완료시키면 안 된다.
2. `nmap -sV 대상`은 기본 TCP 포트 선택에 대한 포트 결과와, 그중 발견된 서비스의 버전 정보를 출력하는 것이 정상이다. `-sV`가 포트 범위를 지정하는 것은 아니다.
3. `-A`는 `-O`, `-sV`, `-sC`, `--traceroute` 조합이다. `-p-`와 동의어가 아니다.
4. OS 탐지는 일반적으로 최소 한 개의 열린 TCP 포트와 한 개의 닫힌 TCP 포트가 있으면 훨씬 정확하다. fixture에 근거가 부족하면 “추정 불가/신뢰도 낮음”이 정확하다.
5. 문서의 Nmap 옵션은 전체 옵션 목록이 아니다. 예를 들어 공식 요약에는 대상 목록 파일, 제외 대상, 스크립트 관련 옵션, 서비스 버전 경량/전체 모드 등이 더 있다.

**주요 근거:** Nmap 공식 옵션 요약, 호스트 검색, 서비스/버전 탐지, OS 탐지, 포트 지정 문서.

---

## 1.2 `ip` (iproute2)

**전체 판정: 🟡 옵션은 실제로 존재하나, 전역 옵션과 하위 명령 적용 범위를 구분해야 한다.**

| 옵션 | 실제 의미 | 결과 변화 |
|---|---|---|
| `-br`, `-brief` | 주소·링크·이웃 등 일부 지원 하위 명령에서 기본 정보만 표 형태로 표시 | `IFACE STATE ADDRESS` 형태의 간단 표. 모든 `ip` 하위 명령에 적용되는 것은 아님 |
| `-a`, `-all` | 지정한 명령을 지원되는 모든 객체에 실행 | 해당 하위 명령이 `-all`을 지원할 때만 동작. “모든 인터페이스를 항상 보여준다”로 고정하면 안 됨 |
| `-s`, `-stats`, `-statistics` | 통계/상세 정보 추가. 반복하면 더 많은 정보 | RX/TX bytes, packets, errors, drops 등 통계 항목 추가 가능 |
| `-d`, `-details` | 상세 정보 출력 | 링크/주소 등의 추가 속성 표시 |
| `-h`, `-human`, `-human-readable` | 지원되는 통계 값을 사람이 읽기 쉬운 단위로 표현 | 숫자 단위/접미사 표시 변경. 단순히 IP 주소를 사람이 읽기 쉬운 형태로 바꾸는 옵션이 아님 |
| `-4` | IPv4 주소 패밀리 사용 | IPv4 항목만 표시/적용 |
| `-6` | IPv6 주소 패밀리 사용 | IPv6 항목만 표시/적용 |
| `-o`, `-oneline` | 레코드를 한 줄로 출력 | 줄바꿈 형식 변경. 주소/상태 자체는 유지 |
| `-j`, `-json` | JSON 출력 | 표 대신 JSON 구조 출력 |
| `-p`, `-pretty` | JSON 출력을 들여쓰기해 읽기 쉽게 표시 | `-j`와 함께 사용해야 의미가 분명함. JSON이 아닌 출력에 pretty 효과를 임의 적용하지 말 것 |
| `-c`, `-color` | 색상 출력 제어. JSON을 선택하면 색상 옵션은 무시됨 | 터미널 색상만 바꿈. 데이터는 바뀌지 않음 |
| `-n`, `-netns <NETNS>` | 지정한 네트워크 네임스페이스에서 `ip` 명령 실행 | `-n` 뒤에 네임스페이스 인수가 필요함. 단독 boolean 옵션으로 파싱하면 안 됨 |

**문서의 예시 `ip -br a` 판정:** 유효하다. `a`는 `address` 하위 명령의 축약형이며, `-a` 옵션과는 다른 위치/역할이다. `ip -a`의 `-a`는 실제 전역 옵션 `--all`이다. 이 둘을 토큰 위치로 구분해야 한다.

**출력 모델:**
- `ip addr show`: 인터페이스별 주소와 scope, prefix 등.
- `ip -br addr show`: 요약 표.
- `ip -4 addr show`/`-6`: 주소 패밀리 필터.
- `ip -s link show`: 통계 열 추가.
- `ip -j -p addr show`: JSON + 들여쓰기.
- `ip -n <namespace> ...`: 지정 네임스페이스 fixture에서 조회.

**필수 수정:** 문서의 `-n` 설명에 `<NETNS>` 인수를 추가하고, `-p`를 `-j`와 연결하며, `-br`의 지원 하위 명령 한계를 표시한다.

---

## 1.3 `ss`

**전체 판정: ✅ 나열 옵션은 대체로 유효. 기본 출력과 옵션 출력의 차이를 분명히 해야 한다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-a` | listening + non-listening 소켓 전체 | 기본에서 제외되는 대기 소켓 포함 |
| `-l` | listening 소켓만 | LISTEN/UNCONN 등 대기 상태 중심. 기본 출력에서 빠지는 listening 소켓을 포함 |
| `-t` | TCP 소켓만 | TCP 행만 표시 |
| `-u` | UDP 소켓만 | UDP 행만 표시 |
| `-x` | UNIX domain 소켓 | 로컬 프로세스 간 UNIX 소켓 표시 |
| `-w` | RAW 소켓 | RAW 소켓 표시 |
| `-n` | 숫자 주소/포트 유지, 서비스명 변환 안 함 | `ssh` 대신 `22`와 같이 숫자로 표시 |
| `-p` | 소켓을 사용하는 프로세스 정보 | PID/프로세스명 추가. 다른 사용자 프로세스는 권한에 따라 안 보일 수 있음 |
| `-e` | 확장 소켓 정보 | UID, inode, socket cookie 등 추가 |
| `-m` | 소켓 메모리 사용 정보 | skmem 관련 필드 추가 |
| `-o` | 타이머 정보 | timer/retransmission 필드 추가 |
| `-i` | 내부 TCP 정보 | RTT, congestion, retransmission 등 TCP 내부 통계 추가 |
| `-s` | 전체 소켓 통계 요약 | 개별 연결 표 대신 요약 통계 중심 |
| `-4`, `-6` | IPv4/IPv6 필터 | 선택한 주소 패밀리만 표시 |
| `-r` | 숫자 주소/포트 해석 시도 | IP/포트가 이름으로 바뀔 수 있음. DNS/서비스 이름 해석 지연 가능 |
| `-H` | 헤더 줄 생략 | 컬럼 제목이 사라짐 |
| `-O` | 각 소켓을 한 줄로 표시 | 긴 형식이 한 줄 레코드로 바뀜 |

**문서의 `ss -tuln` 예시:** 문법상 유효하다. TCP+UDP, listening only, numeric 출력이다. 다만 문서의 샘플에 IPv6 리스닝 소켓과 UDP 소켓을 섞어 보여주려면 fixture의 주소 패밀리/상태가 옵션과 일치해야 한다.

**중요한 기본값:** 옵션 없이 `ss`를 실행하면 기본적으로 listening이 아닌 열린 소켓을 보여준다. `ss`만 쳤는데 LISTEN 표를 출력하는 고정 동작은 실제와 다르다.

## 1.4 `netstat`

**전체 판정: ✅ 옵션은 유효하나 `-r`, `-s`, `-i`, `-g`는 소켓 표의 필터가 아니라 출력 모드를 바꾼다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-a` | listening/non-listening 소켓 모두 | 연결/대기 소켓을 함께 표시. `-i`와 결합하면 down 인터페이스도 표시 가능 |
| `-l` | listening 소켓만 | 대기 소켓만 |
| `-t` | TCP | TCP 소켓만 |
| `-u` | UDP | UDP 소켓만 |
| `-n` | 숫자 IP/포트/사용자 표시 | 이름 해석 생략 |
| `-p` | PID와 프로그램명 표시 | 권한이 없으면 PID/프로그램명이 `-`로 나올 수 있음 |
| `-r` | 라우팅 테이블 | 라우팅 테이블 모드. 일반 소켓 행이 아님 |
| `-s` | 프로토콜별 통계 | TCP/UDP 등의 요약 통계 |
| `-i` | 네트워크 인터페이스 통계 | RX/TX packet/error/drop 표 |
| `-g` | multicast group membership | 멀티캐스트 그룹 목록 |
| `-c` | 1초마다 반복 | 단일 출력이 아니라 반복 출력. 시뮬레이터에서는 반복/샘플 횟수로 안전하게 표현 |
| `-e` | 추가 상세 정보 | UID 등 추가 필드 |
| `-W` | 주소를 자르지 않고 폭을 늘림 | 컬럼 잘림 감소 |
| `-4`, `-6` | IPv4/IPv6 | 주소 패밀리 필터 |

추가 주의: `netstat`은 오래된 `net-tools` 패키지 도구이며 모든 최신 Linux에 기본 설치되는 것은 아니다. 최신 Linux에서는 `ss`가 일반적인 대체 도구다. `netstat -r`, `-i`, `-g`, `-s`의 결과를 모두 같은 TCP/UDP 표로 만들면 틀린다.

---

## 1.5 `ping`

**전체 판정: ✅ 나열한 옵션은 iputils 환경에서 유효하다. 하지만 문서의 목록은 전체 옵션이 아니다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-4` | IPv4 전용 | IPv4 주소/응답만 |
| `-6` | IPv6 전용 | IPv6 주소/응답만 |
| `-c COUNT` | 송신 요청 개수 제한 | 지정 횟수 후 종료. 요약의 transmitted/received 수가 반영 |
| `-i SEC` | 요청 간격 | 시간 간격 변화 |
| `-s BYTES` | ICMP 데이터 크기 | `bytes from` 응답 크기 변경 |
| `-W SEC` | 개별 응답 대기 시간 | 응답 타임아웃 기준 변경 |
| `-w SEC` | 전체 실행 deadline | 전체 테스트 종료 시한 변경. `-W`와 다름 |
| `-n` | 역방향 DNS 이름 해석 안 함 | 호스트 이름 대신 숫자 주소 |
| `-q` | quiet | 개별 응답 줄을 생략하고 통계 요약 중심 |
| `-v` | verbose | 추가 상세 출력 |
| `-D` | 각 출력 줄 앞에 timestamp | 시간표시 추가 |
| `-O` | 아직 응답되지 않은 이전 probe 보고 | 미응답 요청 상태 메시지 추가. OS 탐지 옵션이 아니다 |

**문서에서 빠진 주요 iputils 옵션 예:** `-a`, `-A`, `-B`, `-e`, `-I`, `-l`, `-m`, `-M`, `-N`, `-p`, `-Q`, `-S`, `-t`, `-T`, `-f` 등. 따라서 “전체 옵션”이라는 표현은 부정확하다. 실제 설치된 iputils 버전에 맞춰 지원 여부를 명시해야 한다.

## 1.6 `traceroute`

**전체 판정: 🟡 Linux traceroute 구현 기준에서는 대체로 맞다. BusyBox/macOS/Windows의 traceroute는 옵션이 다르다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-4` / `-6` | IPv4/IPv6 경로 추적 | 주소 패밀리 변경 |
| `-n` | hop 주소를 이름으로 바꾸지 않음 | 숫자 IP만 표시 |
| `-m HOPS` | 최대 hop 수 | 표시할 경로 단계 상한 변경 |
| `-q COUNT` | hop당 probe 수 | 각 hop의 응답 시간 샘플 개수 변경 |
| `-w SEC` | probe별 응답 대기 시간 | `*` 타임아웃 표시 여부 등에 영향 |
| `-I` | ICMP probe 방식 | ICMP 방식으로 구분 |
| `-T` | TCP SYN probe 방식 | TCP 방식으로 구분 |
| `-U` | UDP probe 방식 | UDP 방식으로 구분 |
| `-p PORT` | 목적지 포트/초기 포트 지정(구현·방법에 따라 문맥 영향) | 포트 기반 probe의 목적지 포트 표시 |

실제 경로는 라우터/방화벽/네트워크 상황에 따라 달라지므로 fixture에서는 hop별 결과를 합성 데이터라고 명확히 밝혀야 한다.

---

# 2. DNS 및 도메인 조회

## 2.1 `dig`

**전체 판정: ✅ 문서 옵션은 BIND `dig` 기준으로 유효하다. `+noall`과 `+answer`의 조합 순서를 주의한다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-4` / `-6` | DNS 질의 전송에 쓸 IPv4/IPv6 제한 | 전송 패밀리 제한 |
| `-x` | IP 주소의 역방향 조회(PTR) | 질의 이름을 reverse mapping 이름으로 변환 |
| `-t TYPE` | 질의 레코드 타입 지정 | A/AAAA/MX/NS/TXT/CNAME 등 해당 타입의 answer |
| `-p PORT` | DNS 서버 비표준 포트 지정 | 서버 질의 포트 변경 |
| `-q NAME` | 질의 이름을 명시 | 다른 인수와 이름이 혼동되지 않게 구분 |
| `+short` | 간결한 답 출력 | 보통 answer 값 위주로 표시 |
| `+noall` | 모든 일반 출력 섹션 표시 플래그 해제 | 아무 섹션도 안 보일 수 있음 |
| `+answer` | answer 섹션 표시 | `+noall +answer` 조합에서 answer 섹션만 출력 |
| `+trace` | 루트부터 위임 경로를 따라가는 iterative trace | 여러 DNS 서버 단계/위임 출력. `+dnssec`도 함께 활성화됨 |
| `+dnssec` | DNSSEC OK(DO) bit를 질의에 설정해 DNSSEC 레코드 요청 | DNSSEC 관련 정보가 포함될 수 있음. “서명을 검증 완료했다”와 같은 의미는 아님 |
| `+tcp` | DNS 질의를 TCP로 수행 | UDP 대신 TCP transport 사용 |

**문서 예시 `dig name A +short`:** 문법상 유효하다. 다만 실제 도메인에 대해선 DNS 데이터/캐시/권한 DNS 응답에 따라 결과가 달라진다. `.local`은 일반 공용 DNS 실습 도메인과 다르게 로컬 이름 처리 정책이 적용될 수 있으므로 고정 IP를 출력하려면 fixture 내부에서만 resolve해야 한다.

## 2.2 `nslookup`

**전체 판정: 🟡 BIND 9 `nslookup` 기준으로 대부분 지원. 옵션형식과 interactive `set` 명령을 혼합하지 않도록 해야 한다.**

BIND `nslookup`은 interactive와 non-interactive 두 모드가 있다. 명령 인수가 없으면 interactive prompt에 들어갈 수 있다. CLI 옵션은 조회 이름/서버보다 앞에 둔다.

| 문서의 표기 | 실제 의미/주의 | 출력 변화 |
|---|---|---|
| `-debug` | 전체 응답 패킷 및 중간 응답 정보를 더 자세히 출력하는 디버그 모드 | query/response 세부 출력 증가 |
| `-d` | 구현/버전별로 의미가 혼동될 수 있다. BIND nslookup의 문서화된 interactive 키워드는 `nodebug`이고, `d2`는 동작 추적을 더 자세히 표시한다. `-d`를 무조건 `-debug`의 축약이라고 단정하지 말 것 | BIND 버전별 parser 기준을 고정해야 함 |
| `-type=TYPE` | 조회 레코드 타입 지정. BIND에서는 `-query=TYPE`/`-type=TYPE` 계열 형식 지원 | 지정 타입 결과 표시 |
| `-timeout=SEC` | 응답 대기 timeout 설정 | 대기 시간/timeout 표시 |
| `-retry=COUNT` | 재시도 횟수 설정 | retry 횟수 변경 |
| `-port=PORT` | DNS 서버 포트 변경 | 기본 53이 아닌 지정 포트 |
| `-vc` | virtual circuit 방식, TCP 사용 | TCP 질의로 구분 |
| `-recurse` | 재귀 요청 설정 | DNS RD bit/재귀 질의 요청 |
| `-norecurse` | 재귀 요청 해제 | 비재귀 질의 요청 |

`type`, `timeout`, `retry`, `port`, `recurse`, `vc` 등은 BIND `nslookup` interactive 모드의 `set keyword=value` 형식으로도 설정할 수 있다. 문서가 CLI 옵션과 interactive 명령을 함께 설명한다면 두 문법을 분리해야 한다.

## 2.3 `host`

**전체 판정: ✅ BIND 9 `host` 기준으로 나열한 옵션은 유효하다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-a` | 보통 `-v -t ANY`에 해당하는 전체/상세 질의 | 가능한 여러 DNS 레코드/상세 출력. ANY 결과가 모든 데이터를 항상 반환하는 것은 아님 |
| `-t TYPE` | 레코드 타입 지정 | 지정 타입 결과만 |
| `-4`, `-6` | IPv4/IPv6 질의 전송 제한 | 전송 패밀리 변경 |
| `-v` | verbose 출력 | 상세 DNS 메시지/디버그 출력 |
| `-r` | 재귀 사용을 막음 | recursive query 요청을 하지 않음 |
| `-W SEC` | 서버 응답 대기 시간 | timeout 기준 변경 |
| `-R COUNT` | 재시도 횟수 | retry 수 변경 |

BIND `host`는 다른 DNS 구현과 옵션/기본값이 다를 수 있다. 문서에 구현을 “BIND 9 host”라고 고정하는 것이 좋다.

## 2.4 `whois`

**전체 판정: 🟡 Debian `whois` 클라이언트 기준으로 옵션은 맞지만 클라이언트 구현별 차이가 있다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-h HOST` | 지정 WHOIS 서버에 연결 | 조회 서버 변경 |
| `-p PORT` | 지정 포트에 연결 | 목적지 포트 변경 |
| `-H` | 일부 레지스트리가 표시하는 법적 고지 문구 생략 | 고지 문구 표시 여부 변경 |
| `-I` | 먼저 IANA에 질의하고 referral을 따라 권한 있는 WHOIS 서버로 이동(Debian whois client) | referral/2단계 조회 동작. 개인정보성 조회 대상 문자열이 IANA 서버로 전달될 수 있으므로 시뮬레이션에서 실제 쿼리 금지 |
| `-v` | Debian whois에서는 유형(type) 조회 문법과 연결되는 옵션이 있어 일반적인 “verbose”로 해석하면 안 될 수 있음 | `-v TYPE` 등 실제 클라이언트 문법을 기준으로 재검토 |

**수정 필요:** `-v`를 무조건 verbose로 설명하지 말고, Debian whois의 `whois -v TYPE` 문법과 클라이언트별 차이를 명시한다. `-I`는 모든 whois 클라이언트에 공통인 옵션이 아니다.

---

# 3. 웹 진단

## 3.1 `curl`

**전체 판정: 🟡 옵션은 대부분 맞지만 `-i/--include`의 이름 변경과 `-X`의 오해, `MISSING` 표시에 주의.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-I`, `--head` | HTTP HEAD 요청을 사용해 헤더만 받음 | status line/response headers만 출력. 본문 없음 |
| `-i` | 응답 헤더를 본문과 함께 출력. 최신 curl에서는 `--show-headers`가 새 이름이고 과거 `--include` 이름도 호환 유지 | 헤더 + body 출력 |
| `--include` | `--show-headers`의 이전 이름. 현재 문서에서 계속 호환되지만 신규 설명은 `--show-headers`를 사용 | 헤더 + body |
| `-L`, `--location` | 리디렉션 응답을 따라감 | 3xx 이후 최종 응답을 포함할 수 있음 |
| `-s`, `--silent` | 진행률/진단 메시지를 감춤. 요청한 body 출력은 여전히 가능 | progress meter 생략 |
| `-S`, `--show-error` | `-s`와 함께 사용해도 오류 메시지는 보임 | silent + error messages |
| `-v`, `--verbose` | 전송/연결 상세 진단 | 요청/연결/헤더 진단 정보 추가 |
| `-A`, `--user-agent STR` | User-Agent 값 지정 | 요청 헤더 값 변경. 응답 내용은 서버에 따라 달라질 수 있음 |
| `-H`, `--header HDR` | 사용자 지정 HTTP 헤더 추가/변경 | 요청 헤더 변경 |
| `-X`, `--request METHOD` | 실제 HTTP method 문자열 지정 | method 문자열은 바뀌지만 curl의 내부 동작 방식까지 해당 method에 맞게 바꾸지는 않음 |
| `--max-time SEC` | 전체 transfer 최대 소요 시간 | 시간 초과 시 timeout 오류 |
| `--connect-timeout SEC` | 연결 성립까지의 최대 대기 시간 | 연결 단계 timeout |
| `--max-redirs COUNT` | `-L` 리디렉션 추적 시 최대 횟수 | 리디렉션 한도 적용 |
| `-G`, `--get` | `-d` 등으로 지정한 데이터를 GET query string으로 이동 | URL query string에 값 표시. 단독으로 임의 query를 생성하지 않음 |

### curl 출력 예시의 중요한 문제

문서의 `curl -I` 출력 예시에 있는 다음 줄은 curl 자체가 기본으로 만들지 않는다.

- `X-Frame-Options: MISSING`
- `Content-Security-Policy: MISSING`
- `Strict-Transport-Security: MISSING`
- `Transfer summary: method=HEAD ...`

서버가 헤더를 보내지 않았다면 raw curl 출력에는 해당 헤더 줄이 없다. “MISSING”은 HTTP 응답을 읽어 헤더 존재 여부를 판정하는 **별도 분석 도구**가 만들어야 한다. 이 결과는 `curl` raw output과 `header-audit`/`webobserve` 분석 결과로 분리해야 한다.

또한 `-X HEAD`는 올바른 HEAD 동작을 자동으로 수행하는 대체 옵션이 아니다. 실제 HEAD 요청은 `-I/--head`를 사용하는 것이 맞다.

## 3.2 `fingerprint`, `webobserve`

**판정: 🧩 HACKHUB 전용.**

이름과 옵션(`--headers`, `--tls`, `--cookies`, `--summary`)은 표준 Linux 도구가 아니다. 외부 공식 매뉴얼과 일치 여부를 검사할 수 없다. HACKHUB 자체 명령으로 정의하고, 각 옵션이 출력 필드를 명시적으로 선택하게 만들어야 한다.

- `fingerprint --headers`: HTTP header fixture만 표시.
- `fingerprint --tls`: TLS 인증서·프로토콜·암호군 fixture만 표시.
- `webobserve --headers`: 보안 헤더 존재 여부 분석 결과.
- `webobserve --cookies`: 쿠키의 Secure/HttpOnly/SameSite 등 속성 분석.
- `--summary`: 전체 결과를 짧게 요약.

실제 웹 요청을 보내지 않는 모드라면 모든 출력에 `SIMULATION / FIXTURE`를 붙인다.

---

# 4. 시스템·로그·방화벽·계정 감사

## 4.1 `journalctl`

**전체 판정: ✅ 나열한 옵션은 systemd 기준으로 유효하다. 일부 필터 의미를 더 정확히 해야 한다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-b`, `--boot[=ID]` | 현재 또는 지정 boot의 로그 조회 | 지정 부팅 세션의 로그만 |
| `-n`, `--lines=COUNT` | 최근 로그 항목 수 제한. 기본값은 보통 10 | 최근 COUNT개 항목만 표시 |
| `-p`, `--priority=LEVEL` | 해당 priority와 더 높은 중요도(숫자가 작음)의 로그 필터. 범위도 지정 가능 | warning 지정 시 warning, err, crit, alert, emerg 등이 포함될 수 있음 |
| `-u`, `--unit=UNIT` | 특정 systemd unit의 로그 | 지정 서비스/유닛 관련 로그 |
| `-k`, `--dmesg` | 커널 메시지만. 현재 boot 필터도 함축 | 커널 로그 전용 |
| `-r`, `--reverse` | 최신 항목부터 역순 출력 | 출력 순서 변경 |
| `-o`, `--output=FORMAT` | short/json/cat/verbose 등 출력 형식 변경 | 로그 내용의 표현 형식 변경 |
| `--since TIME` | 기준 시각 이후 | 시작 시간 필터 |
| `--until TIME` | 기준 시각 이전 | 종료 시간 필터 |
| `--no-pager` | pager로 넘기지 않고 표준 출력 | 페이지 분할 없이 출력 |
| `--list-boots` | 저장된 boot 세션 목록과 시간 범위 | 로그 내용 대신 boot 목록 표 |

**중요:** `-p warning`을 “warning만”으로 처리하면 잘못이다. 단일 priority 지정은 그 단계보다 우선순위가 높은 메시지도 포함한다. 로그 fixture는 timestamp, unit, boot ID, priority를 필드로 갖춰 옵션에 따라 실제로 필터링해야 한다.

## 4.2 `grep`

**전체 판정: ✅ 나열 옵션은 GNU grep 기준으로 유효하다. 각 옵션은 서로 다른 결과 필터/표시를 해야 한다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-i` | 대소문자 무시 | 대/소문자 차이를 무시하고 매칭 |
| `-n` | 줄 번호 표시 | `LINE_NUMBER:TEXT` |
| `-v` | 일치하지 않는 줄 출력 | 매칭 반전 |
| `-E` | 확장 정규식 사용 | ERE 문법으로 패턴 해석 |
| `-F` | 고정 문자열 검색 | 정규식 메타문자를 특별한 문법으로 해석하지 않음 |
| `-r` | 디렉터리 재귀 검색 | 하위 디렉터리의 파일도 검색 |
| `-c` | 일치하는 줄 수 출력 | 일치 문자열 출현 횟수가 아니라 일치하는 행의 수 |
| `-l` | 일치 항목이 있는 파일 이름만 출력 | 본문 줄을 출력하지 않음 |
| `-w` | 단어 전체 일치 | 단어 경계가 아닌 일부 문자열 매칭을 제한 |
| `-o` | 일치한 문자열 부분만 출력 | 줄 전체가 아닌 매칭 부분 |
| `-A COUNT` | 일치 줄 뒤쪽 COUNT줄 표시 | after-context |
| `-B COUNT` | 일치 줄 앞쪽 COUNT줄 표시 | before-context |
| `-C COUNT` | 앞뒤 COUNT줄 표시 | context |
| `--color=WHEN` | 매치 부분 색상 | auto/always/never에 따른 강조 |

추가 주의:
- `-E`와 `-F`는 서로 다른 matcher 모드이므로 결과가 달라진다.
- `-c`와 `-l`, `-o`는 본문 출력 형태를 바꾸는 옵션이라 fixture 출력 엔진이 실제로 결과를 재구성해야 한다.
- `-A/-B/-C`는 반드시 숫자 인수가 필요하다.
- 문서 목록은 GNU grep의 모든 옵션이 아니라 선택 목록이다.

## 4.3 `ufw`

**전체 판정: 🟡 명령은 맞다. `--dry-run`은 일반 출력 옵션이 아니라 명령 전역의 실행 억제 옵션이다.**

| 문서 항목 | 실제 의미 | 출력/동작 |
|---|---|---|
| `status` | 방화벽 상태와 UFW 관리 규칙 표시 | Status active/inactive + 규칙 목록 |
| `status verbose` | 기본 상태에 logging/default policies 등 상세 정보 | 상세 상태 |
| `status numbered` | 규칙 번호를 붙여 표시 | 번호가 붙은 rules list |
| `show added` | 사용자가 추가한 규칙을 명령 형태로 표시 | 추가한 규칙 목록 |
| `version` / `--version` | UFW 버전 표시 | 버전 문자열 |
| `--dry-run` | 설정을 변경하지 않고 변경될 내용을 출력 | 수정 명령 전반의 미리보기. `ufw [--dry-run] status`처럼 전역 문법 위치에 둔다 |

시뮬레이터에서는 UFW fixture 읽기 명령만 구현하고, allow/deny/enable/reset 같은 실제 시스템 변경 명령은 네트워크·방화벽을 변경하지 않는 가상 미리보기로 제한한다.

## 4.4 `iptables`

**전체 판정: ✅ 목록·표시 옵션은 유효하다. `-x`와 `--line-numbers`의 적용 범위를 구분해야 한다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-L [CHAIN]` | 선택 table/chain의 규칙을 사람이 읽는 형태로 나열 | Chain, target, prot, opt, source, destination 등 |
| `-S [CHAIN]` | 규칙을 iptables 명령 형태로 출력 | `-P`, `-A` 등의 rule syntax |
| `-n` | IP/포트/이름을 숫자로 표시 | DNS/서비스 이름 변환 없음 |
| `-v` | 상세 출력 | packet/byte counter 등 표시 |
| `-t TABLE` | filter/nat/mangle/raw 등 table 선택 | 다른 table의 규칙 데이터 |
| `-x` | 정확한 counter 수치 표시. 주로 `-L` 출력의 counter 표시에 적용 | K/M/G 반올림 대신 정수 counter |
| `--line-numbers` | 규칙 번호 표시 | Chain 내 rule number prefix |

주의: `iptables -S` 출력은 명령식이고, `iptables -L` 출력은 표 형태다. 서로의 출력 샘플을 섞으면 안 된다. `-t nat`는 기본 `filter`와 다른 fixture를 출력해야 한다.

## 4.5 `fail2ban-client`

**전체 판정: ✅ 나열한 명령은 유효하나, `version`은 client/server 동작 버전을 구분할 수 있다.**

| 명령 | 실제 의미 | 결과 |
|---|---|---|
| `status` | Fail2ban server 전체 상태 및 jail 개요 | jail 목록/상태 요약 |
| `status <JAIL>` | 특정 jail 상태 | 현재 실패 횟수, banned IP 등 |
| `ping` | server 응답 확인 | server alive/응답 결과 |
| `version` | 실행 중 서버 버전 표시 | version 문자열 |

버전/상태는 실행 중 daemon과 client의 설치 상태에 따라 다를 수 있다. 시뮬레이터에서는 fixture 버전을 고정한다.

---

# 5. 프로세스·파일·서비스·계정 명령

## 5.1 `ps`

**전체 판정: 🟡 옵션은 대부분 맞지만 `aux`를 세 옵션의 완전한 동의어로 표현하면 부정확하다.**

| 옵션/표기 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-e`, `-A` | 모든 프로세스 선택 | 전체 프로세스 목록 |
| `-f` | full format | UID/PPID/start time/command 등 필드 추가 |
| `-u USER` | 사용자 기반 선택/사용자 중심 표시(PS personality/옵션 문맥 영향) | 사용자 조건/형식 반영 |
| `-p PID` | 지정 PID 선택 | 해당 프로세스만 |
| `-o FORMAT` | 표시할 컬럼 사용자 지정 | 지정 컬럼만, 지정 순서 |
| `--sort KEY` | 지정 키로 정렬 | 행 순서 변경 |
| `-a` | BSD 문맥에서 세션 리더가 아닌 터미널 연관 프로세스 선택 등 selection 의미 | 프로세스 선택 범위에 영향 |
| `-x` | controlling terminal 없는 프로세스 포함(BSD 문맥) | daemon/background process 포함 범위 변화 |
| `-r` | running 상태 프로세스만 선택 | 상태가 R인 프로세스 위주 |
| `aux` | BSD 스타일 옵션 조합: `a`(터미널 관련 선택 범위), `u`(사용자 지향 출력 형식), `x`(터미널 없는 프로세스 포함) | 흔히 전체 프로세스의 사용자 지향 표 형식으로 사용 |

`ps aux`는 BSD 스타일 표기이며 `ps -aux`처럼 하이픈을 붙인 표기와 동일하다고 단정하면 안 된다. 시뮬레이터는 parser에서 BSD/Unix option style을 구분한다.

## 5.2 `lsof`

**전체 판정: 🟡 모든 옵션은 실제 존재하지만 `-a`의 뜻을 정확하게 구현해야 한다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-i[PROTO][@HOST][:SERVICE]` | Internet socket 파일 선택. 인수 생략 시 Internet socket 전체 | TCP/UDP/host/port 조건별 소켓만 |
| `-P` | 포트명을 서비스명으로 바꾸지 않고 숫자로 표시 | `https` 대신 `443` |
| `-n` | IP를 hostname으로 변환하지 않음 | 숫자 IP 유지 |
| `-p PID` | PID 기준 선택 | 해당 PID가 연 파일/소켓 |
| `-u USER` | 사용자 기준 선택 | 해당 사용자 프로세스의 파일 |
| `-c COMMAND` | command name 기준 선택 | 명령명과 매칭되는 process |
| `-t` | terse output, PID만 출력 | 상세 파일 표 대신 PID list |
| `-a` | 여러 선택 옵션을 AND 결합. 기본은 선택 그룹이 OR로 결합되는 동작 | `-p`와 `-u`를 함께 지정할 때 두 조건을 모두 만족하는 항목만 |

예를 들어 `-a`를 “all” 또는 “전체 목록”으로 구현하면 틀린다. 정확히는 selection 조건을 AND로 묶는 modifier다.

## 5.3 `systemctl`

**전체 판정: ✅ 나열 옵션과 명령은 systemd 기준으로 맞다. 하위 명령에 따른 적용 범위를 구현해야 한다.**

| 옵션/명령 | 실제 의미 | 출력 변화 |
|---|---|---|
| `--failed` | 실패 상태의 unit만 조회하는 list-unit 동작 | failed unit 목록 |
| `--all` | 기본적으로 생략되는 inactive 등 추가 unit 포함 | 더 넓은 unit 목록 |
| `--type=TYPE` | service/socket/target/timer 등 unit type 필터 | 지정 유형만 |
| `--state=STATE` | load/sub/active state 필터 | 지정 상태만 |
| `--no-pager` | pager 비활성화 | 그대로 표준 출력 |
| `--full` | 긴 unit name/description 등의 ellipsize 생략 | 잘리지 않은 전체 표시 |
| `--plain` | tree 스타일을 단순 목록 형태로 표시 | 트리 장식/계층 출력 차이 |
| `status UNIT` | unit runtime 상태와 최신 journal 정보 | active/inactive/failed, Main PID, recent logs |
| `list-unit-files` | 설치된 unit file과 enablement state 표시 | enabled/disabled/static 등. `list-units`와 다른 데이터 |

`--type`, `--state`, `--failed`, `--all`의 결과는 명령 하위 기능과 결합 방식에 영향받는다. `list-unit-files`는 설치된 unit 파일 조회이므로 현재 실행 중/로드된 unit 목록과 동일한 fixture를 사용하면 안 된다.

## 5.4 `last`

**전체 판정: ✅ 나열 옵션은 util-linux 기준으로 유효하다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-n COUNT` | 표시할 로그인 레코드 최대 개수 | 최근 COUNT개 행 |
| `-a` | hostname을 마지막 컬럼에 표시 | remote host 표기 위치 변화 |
| `-F` | 로그인/로그아웃 날짜·시간 전체 표시 | full timestamp |
| `-x` | shutdown/runlevel 변경 이벤트 포함 | system event 행 추가 |
| `-w` | user/domain/IP 전체 문자열을 자르지 않고 표시 | 넓은 컬럼 |

`last`는 일반적으로 `/var/log/wtmp`의 로그인 기록을 읽는다. 현재 접속자의 즉시 상태를 읽는 `who`와 다른 데이터다.

## 5.5 `who`

**전체 판정: ✅ 옵션은 맞지만 `-a`는 여러 개별 옵션의 조합이다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-a` | boot/dead/login/process/runlevel/clock/message/idle 정보를 함께 포함하는 all 조합 | 더 많은 계정/세션 이벤트 행 |
| `-b` | 마지막 boot 시각 | boot time 행 |
| `-d` | dead process 기록 | dead session 행 |
| `-H` | 헤더 표시 | 컬럼 제목 |
| `-m` | 표준 입력 터미널과 관련된 사용자만 | 현재 terminal-associated user |
| `-q` | 로그인 이름을 간단히 나열하고 사용자 수 표시 | count 중심 형식 |
| `-r` | runlevel 표시 | runlevel 행 |
| `-u` | idle time 포함 | idle 컬럼 |
| `-T` | terminal message 상태 표시 | +, -, ? 등 메시지 상태 컬럼 |

## 5.6 `df`

**전체 판정: ✅ 나열 옵션은 GNU df에서 유효하다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-h` | 1024 기반 human-readable 단위 | K/M/G 등 |
| `-H` | 1000 기반 SI 단위 | K/M/G decimal 기준 |
| `-T` | filesystem type 출력 | ext4, tmpfs 등 타입 컬럼 |
| `-i` | block 대신 inode 사용량 | Inodes/IUsed/IFree/IUse% 컬럼 |
| `-P` | POSIX portable output format | 출력 폭/형식 변화 |
| `-k` | 1024-byte block 단위 | KiB 기준 |
| `-m` | 1 MiB 블록 단위 | MiB 기준 |

`-h`와 `-H`는 값이 같으면 안 된다. 1000/1024 단위 차이를 반영해야 한다.

## 5.7 `free`

**전체 판정: ✅ procps-ng free 기준으로 모두 유효하다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-b` | bytes | byte 단위 |
| `-k` | KiB | kibibyte 단위(기본값인 구현이 일반적) |
| `-m` | MiB | mebibyte 단위 |
| `-g` | GiB | gibibyte 단위 |
| `-h` | 각 필드를 자동 크기 단위로 표시 | B/Ki/Mi/Gi 등 |
| `-t` | total 행 추가 | Mem+Swap total |
| `-w` | wide mode, buffers와 cache를 개별 컬럼으로 표시 | buffers/cache 열 분리 |
| `-l` | low/high memory 통계 | low/high memory 행 추가 |

`-w`는 단순히 글자 폭만 넓히는 옵션이 아니라 buffers와 cache를 별도 표시하는 모드다.

## 5.8 `uptime`

**전체 판정: ✅ procps-ng 기준으로 맞다.**

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-p` | pretty format | `up 2 hours, 15 minutes` 형식 |
| `-s` | 시스템이 시작된 시각 | `YYYY-MM-DD HH:MM:SS` 형식 |

일반 출력은 현재 시각, 가동 시간, 로그인 사용자 수, load average를 함께 보여준다.

---

# 6. HACKHUB 전용 워크플로우 명령어

이 절의 명령어는 Linux/Unix의 표준 명령이 아니다. 명령 이름과 옵션은 HACKHUB 애플리케이션이 정의한 자체 API/가상 CLI 문법이다. 인터넷 매뉴얼과 “실제 동일 여부”를 대조할 수 없으므로 **문서 내부 기능 요구사항을 기준으로 검증**한다.

## 6.1 화이트햇 모의해킹 실무 워크플로우

| 명령 | 인수/옵션 | 실제 시뮬레이터에서 구현되어야 할 동작 |
|---|---|---|
| `scope-check` | `--target HOST`, `--approval approved|pending`, `--ticket ID` | 승인 상태와 대상/티켓을 저장. `pending`이면 이후 자산 점검 단계가 차단되어야 한다. 승인 대상 밖의 host는 거부한다. |
| `asset-inventory` | `--scope approved|training`, `--format table|json|csv` | 승인된 가상 자산만 출력. format 값에 따라 실제 출력 형식이 달라져야 한다. |
| `service-review` | `--profile baseline|strict`, `--include-process`, `--only-exposed` | strict는 더 엄격한 검토 기준을 적용. include-process는 프로세스 필드를 추가. only-exposed는 노출 서비스만 필터. |
| `web-audit` | `--profile baseline|owasp`, `--headers`, `--cookies`, `--forms`, `--api` | 선택한 검사 영역만 표시. 옵션이 없을 때 기본 검사 영역을 명확히 고정. 실제 웹 요청은 수행하지 않음. |
| `tls-audit` | `--host HOST`, `--profile baseline|strict`, `--certificate`, `--protocols`, `--ciphers` | host별 fixture 선택, profile별 기준 차이, certificate/protocols/ciphers 출력 선택 반영. |
| `access-review` | `--profile`, `--roles`, `--sessions`, `--mfa` | 역할/세션/MFA가 독립 영역으로 표시. 한 영역 검사만으로 다른 항목까지 통과 처리하지 않음. |
| `input-review` | `--profile`, `--encoding`, `--validation`, `--errors` | 인코딩/입력 검증/오류 처리 증거를 분리. 단순 페이지 헤더 점검과 합쳐 완료 처리하지 않음. |
| `api-review` | `--profile`, `--roles`, `--ownership`, `--workflow` | API 역할/객체 소유권/업무 흐름 경계 검사 결과를 독립 표시. |
| `vuln-review` | `--profile`, `--severity`, `--category` | severity/category는 후보 목록의 필터 역할이어야 함. 옵션 값을 결과에 무조건 강제로 덮어쓰면 안 됨. |
| `evidence-collect` | `--finding ID`, `--source headers|config|logs`, `--redact` | finding와 source가 실제 fixture에 연결되어야 함. redact는 비밀/개인 식별 정보 마스킹. |
| `finding-add` | `--id ID`, `--severity`, `--title TEXT` | finding record를 상태에 추가. ID 중복/빈 제목/허용되지 않은 severity 오류 처리. |
| `remediation-plan` | `--finding ID`, `--owner`, `--priority P1|P2|P3` | 존재하는 finding에만 조치 계획 생성. owner/priority 값 검증. |
| `retest` | `--finding ID`, `--check headers|auth|service`, `--regression` | 해당 finding과 검사 종류를 연결. 테스트 증거가 없으면 자동 PASS 금지. |
| `assessment-status` | `--verbose` | 완료/미완료 단계, 누락 증거, 승인 범위 표시. verbose는 세부 상태 추가. |
| `report` | `--format text|markdown|json`, `--include-evidence`, `--include-limitations` | 텍스트/Markdown/JSON은 실제로 구조가 달라야 함. 옵션 지정 시 증거/한계 섹션 포함. 미완료 상태면 draft 표시. |

**워크플로우 상태 제약:** `scope-check approved` 전에 자산 조사/점검이 완료되면 안 된다. `web-audit`가 통과해도 `input-review`, `access-review`, `api-review`를 자동 완료시키면 안 된다. 최종 보고서는 누락 단계와 미검증 항목을 밝혀야 한다.

## 6.2 블랙햇 관점 · 시스템 침해 단계 학습 명령어

모두 HACKHUB 자체 명령어다. 실제 침입·권한 변경·지속성 설치·원격 제어를 수행하지 않고, 합성 이벤트와 방어 측 관측 흔적만 모델링한다.

| 명령 | 옵션 | HACKHUB에서 기대되는 동작 |
|---|---|---|
| `intrusion-model` | `--phase recon|initial-access|privilege-change|persistence|command-channel|impact` | 선택 단계의 개념/가상 흔적/방어 관측 지표만 출력. 단계 간 상태와 설명을 일치시킴. |
| `system-map` | `--detail`, `--format text|json` | detail은 세부 구성요소 표시. JSON은 유효한 JSON 구조로 출력. |
| `access-path-model` | `--case weak-boundary|stale-session|overbroad-role` | 사례마다 다른 접근 경계 취약 개념과 방어 지표를 출력. 실제 접근 실행 금지. |
| `privilege-indicators` | `--summary`, `--since 1h|24h|7d` | 기간 필터와 요약 출력이 실제 event fixture를 반영. |
| `auth-audit` | `--summary`, `--failed`, `--since`, `--source` | 실패 인증/성공 인증/출처/시간 범위를 필터. |
| `mail-inspect` | `--headers`, `--links`, `--summary` | 메일 원본 헤더/링크 메타데이터/요약을 선택 출력. 메일 발송/수집 기능 없음. |
| `ioc-check` | `--dataset training|sample`, `--summary`, `--type ip|domain|hash` | 선택 dataset/type에 맞는 합성 IOC만 검사. 진짜 외부 threat feed라고 주장하지 않음. |
| `timeline` | `--last 1h|24h|7d`, `--source auth|web|system`, `--format text|json` | 기간/출처 필터, 형식 변경이 결과에 반영. |
| `event-view` | `--recent`, `--severity low|medium|high`, `--limit COUNT` | 최근 이벤트/심각도/개수 제한에 따라 목록 변경. |
| `log-correlate` | `--window 15m|1h|24h`, `--source`, `--summary` | 시간창과 로그 출처를 반영해 이벤트 연결. 신뢰도와 불확실성 표기. |

## 6.3 사고 대응 및 백도어 개념 분석

| 명령 | 성격 | 상태/출력 요구사항 |
|---|---|---|
| `backdoor-hunt` | HACKHUB 전용 탐지 시나리오 | 비인가 서비스/메타파일/통신 지표 등 합성 증거를 발견하고 evidence-preserved 상태 기록 |
| `isolate-host` | 가상 사고 대응 상태 변경 | 호스트 격리 상태 전환. 실제 네트워크 연결을 끊지 않음 |
| `quarantine-service` | 가상 서비스 격리 | 해당 서비스 fixture를 격리 상태로 변경. 실제 service stop 금지 |
| `rotate-credentials` | 훈련 계정 교체 기록 | 실제 비밀번호/키를 만들거나 바꾸지 않음. 교체 완료라는 이벤트만 기록 |
| `integrity-check` | 기준선 비교 | 비교 결과 PASS/FAIL/UNKNOWN을 표시하고 기준 hash는 합성 데이터임을 알림 |
| `restore-snapshot` | 훈련 환경 복구 | 필요한 대응 단계가 완료됐을 때만 restore 상태로 이동. 실제 파일/VM 변경 금지 |
| `incident-report`, `status` | 대응 단계 확인/보고 | 수행한 조치와 누락 조치, 제한사항, 증거 보존 여부 출력 |
| `backdoor-lifecycle` | 블랙햇 관점 개념 설명 | 비인가 접근/지속성 흔적/주기적 통신/무결성 불일치의 방어 측 관측 개념만 설명 |
| `persistence-indicators` | 합성 지표 조회 | 서비스 목록/무결성 manifest의 합성 drift만 표시 |
| `command-channel-model` | 합성 통신 패턴 설명 | 주기적 outbound indicator 개념 및 방어 탐지 관점만 표시 |
| `impact-assess` | 가상 영향 분석 | 자산/기밀성/무결성/가용성 영향 범위와 대응 우선순위 요약 |

이 명령들의 이름을 실제 Linux 셸 명령인 것처럼 표현하면 안 된다. 가상 CLI 도움말에서 `HACKHUB BUILT-IN COMMAND`로 구분해야 한다.

---

# 7. 가상 Linux 파일시스템 및 셸 명령

## 7.1 `pwd`

문서에는 옵션이 없다고 적혀 있지만 GNU `pwd`에는 다음이 있다.

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-L` | 환경 변수 PWD의 논리 경로 사용(심볼릭 링크 경로 유지 가능) | logical path |
| `-P` | 물리 경로 사용, 심볼릭 링크를 해석 | physical path |

옵션 미지정일 때 GNU coreutils `pwd`는 일반적으로 physical 방식으로 동작한다. 셸 builtin과 외부 실행 파일이 다를 수 있다.

## 7.2 `cd`

`cd`는 외부 실행 파일이 아니라 셸 builtin이다. 문서의 “옵션 없음”은 불완전하다.

| 문법 | 실제 의미 | 출력/상태 |
|---|---|---|
| `cd DIR` | 디렉터리 이동 | 현재 경로 상태 변경 |
| `cd -` | 이전 작업 디렉터리로 이동 | OLDPWD 경로로 이동하고 보통 경로 출력 |
| `cd -L DIR` | logical path 처리 | 심볼릭 링크 경로 유지 |
| `cd -P DIR` | physical path 처리 | 심볼릭 링크 실제 경로로 이동 |

시뮬레이터에서는 허용된 virtual path만 이동하고, 존재하지 않는 경로는 `No such file or directory`와 유사한 오류를 표시해야 한다.

## 7.3 `ls`

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-a` | `.`로 시작하는 숨김 항목 포함, `.`/`..` 포함 | 숨김 파일도 표시 |
| `-l` | long listing format | 권한/링크 수/owner/group/size/time/name |
| `-h` | 사람이 읽기 쉬운 크기 단위 | `-l` 또는 `-s`와 조합되어야 size 표현 차이가 보임 |
| `-R` | 하위 디렉터리 재귀 출력 | 트리/하위 경로 출력 |

문서 옵션은 유효하지만 전체 옵션은 아니다. `ls`에는 정렬, 색상, 파일 종류, 링크 해석, 파일 크기, 권한 표시 등 다양한 옵션이 더 있다.

## 7.4 `tree`

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-a` | 숨김 파일 포함 | dotfile 표시 |
| `-L DEPTH` | 최대 깊이 제한 | 지정 깊이까지만 tree 표시 |

`tree`는 GNU coreutils 기본 명령이 아니라 별도 패키지/프로그램인 경우가 많다. 옵션은 `tree` 구현/버전에 고정해야 한다.

## 7.5 `cat`

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-n` | 모든 출력 줄 번호 | blank 포함 번호 |
| `-b` | 비어 있지 않은 줄에만 번호 | blank line 번호 제외. `-n`과 함께 있으면 `-b`가 우선 |
| `-A` | 비인쇄 문자/탭/줄 끝 표시를 포함한 show-all | 탭/제어 문자/줄 끝을 시각화 |

문서에는 이 세 옵션 외에 `-E`, `-T`, `-s`, `-v` 등이 빠져 있다.

## 7.6 `head`, `tail`

| 명령/옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `head -n COUNT FILE` | 파일 앞 COUNT줄 출력. 기본은 10줄 | 앞쪽 행만 |
| `tail -n COUNT FILE` | 파일 뒤 COUNT줄 출력. 기본은 10줄 | 마지막 행만 |

옵션은 유효하지만 전체 옵션은 아니다. `head`는 bytes/quiet/verbose 등도 있고 `tail`은 follow, bytes, retry 등도 있다. 실시간 로그처럼 보이려면 `tail -f`를 지원할지 별도 구현 결정이 필요하다.

## 7.7 `whoami`

GNU coreutils `whoami`는 현재 effective UID에 연결된 사용자 이름을 표시한다. 실무적으로 데이터 출력 옵션은 거의 없으며 GNU 구현의 `--help`, `--version`은 존재한다. 문서의 “옵션 없음”은 기본 학습 흐름에서는 괜찮지만 “모든 옵션” 문서로는 불완전하다.

## 7.8 `hostname`

GNU coreutils에서 인수 없이 실행하면 현재 host name을 표시한다. host name 인수를 하나 주면 권한이 있는 경우 시스템 hostname을 변경할 수 있다. GNU 버전에서는 `--help`, `--version`이 제공된다. 시뮬레이터에서는 host name을 변경하지 않는 읽기 전용 동작만 허용하는 것이 안전하다.

## 7.9 `uname`

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-a` | 가능한 시스템 정보 모두 | kernel-name, nodename, kernel-release, kernel-version, machine, processor, hardware platform, OS 순서. processor/platform을 알 수 없으면 생략 가능 |
| `-s` | kernel name | Linux 등 |
| `-n` | nodename | hostname |
| `-r` | kernel release | kernel version/release number |
| `-m` | machine hardware name | x86_64 등 |
| `-o` | operating system | GNU/Linux 등 |

문서에 적힌 옵션은 맞다. 다만 `-a`의 출력은 `-s -n -r -v -m -p -i -o`의 단순 문자열 이어 붙이기이며, 일부 값은 플랫폼에서 unknown이면 생략될 수 있다.

## 7.10 `id`

| 옵션 | 실제 의미 | 출력 변화 |
|---|---|---|
| `-u` | effective user ID | UID 숫자 |
| `-g` | effective group ID | GID 숫자 |
| `-G` | 모든 group IDs | 그룹 ID 목록 |
| `-n` | 숫자 대신 이름 | `-u`, `-g`, `-G` 중 하나와 함께 사용해야 함 |
| `-r` | effective 대신 real ID | `-u`, `-g`, `-G` 중 하나와 함께 사용해야 함 |

`id -n` 또는 `id -r`를 단독으로 성공 처리하면 안 된다. 조합이 잘못되면 usage error가 나야 한다.

## 7.11 `history`

**판정: 🔴 문서의 “옵션 없음”은 틀리거나 크게 불완전하다.** Bash `history` builtin에는 다음 옵션이 있다.

| 옵션 | 실제 의미 | 동작 |
|---|---|---|
| `-c` | history list 삭제 | 현재 세션 목록 제거 |
| `-d OFFSET` | 지정 항목 삭제 | history 항목 하나 삭제 |
| `-a` | 새 항목을 history 파일에 append | history file 갱신 |
| `-n` | 파일에서 새 항목 읽기 | 현재 목록에 합침 |
| `-r` | history file을 읽어 목록에 추가 | 파일 기록 불러오기 |
| `-w` | 현재 목록을 history 파일에 덮어쓰기 | 파일 쓰기 |
| `-p ARG` | history expansion 수행 후 출력 | 목록에 저장하지 않음 |
| `-s ARG` | 인수를 한 항목으로 history에 추가 | history 목록 변경 |

HACKHUB의 명령 기록은 브라우저 세션용으로만 유지하고, 실제 사용자 컴퓨터의 history file을 읽거나 변경하면 안 된다.

## 7.12 `date`

**판정: 🟠 문서의 “옵션 없음”은 기본 출력만 의미한다면 괜찮지만 전체 옵션으로는 불완전하다.** GNU date의 주요 옵션은 다음과 같다.

| 옵션 | 실제 의미 | 출력 변화/동작 |
|---|---|---|
| `-d STRING` | 지정 날짜/시간 문자열 표시 | 현재 시각이 아니라 지정 시각 계산 |
| `-f FILE` | 파일 각 줄을 날짜 문자열로 처리 | 줄별 변환 출력 |
| `-I[FMT]` | ISO 8601 형식 | date/hours/minutes/seconds/ns 정밀도 |
| `-R` | RFC 5322 형식 | RFC email timestamp |
| `-r FILE` | 파일 수정 시각 표시 | 파일의 modification time |
| `-s STRING` | 시스템 시각 설정 | 실제 시스템 시간 변경 권한 필요. HACKHUB에서는 허용하면 안 됨 |
| `-u` | UTC 사용 | 로컬 시간 대신 UTC |
| `+FORMAT` | 출력 형식 지정 | `%Y-%m-%d` 등 formatting 변경 |

시뮬레이터에서는 `date`를 가상 고정 시각으로 읽기 전용 제공하고, `-s` 같은 시스템 변경 기능은 구현하지 않는다.

---

# 8. 문서에서 “전체 옵션”이라고 부르기 어려운 부분

다음 명령은 현재 문서에 적힌 옵션이 유효하더라도 빠진 옵션이 뚜렷하다.

| 명령 | 가이드가 빠뜨린 예 | 판정 |
|---|---|---|
| Nmap | 대상 목록/제외 대상, 여러 host discovery 옵션, script 옵션, 서비스 버전 경량/전체 모드, 출력 저장 옵션 등 | 옵션 요약이지 전체 옵션 아님 |
| iputils ping | interface, preload, packet pattern, PMTU, TTL, QoS, IPv6 node-info 등 | 선택 목록 |
| traceroute | `--help`, `-f`, `-z`, `-N`, `-M`, `-F`, `--mtu` 등(구현 버전에 따라 다름) | 선택 목록 |
| dig | `+trace`, `+dnssec` 외에도 매우 많은 query/display/transport 옵션 | 선택 목록 |
| curl | 문서에 든 것은 일부만. 현재 curl manual에는 다수의 protocol/HTTP/TLS/output option이 있음 | 일부 옵션 목록 |
| grep | `-e`, `-f`, `-x`, `-q`, `-m`, `-s` 등 빠짐 | 선택 목록 |
| lsof | `-d`, `-g`, `-U`, `-N`, `-s`, `-b` 등 빠짐 | 선택 목록 |
| ps | selection/output/sort/personality options가 훨씬 많음 | 선택 목록 |
| df/free | `--all`, `--block-size`, `--output`, `--si` 등 추가 옵션 | 선택 목록 |
| ls | sort/time/color/format/link options 다수 빠짐 | 선택 목록 |
| cat/head/tail | non-printing/bytes/follow/quiet 등의 옵션 빠짐 | 선택 목록 |
| pwd/cd | logical/physical, previous directory 등 빠짐 | 옵션 누락 |
| history/date | 문서에서는 옵션이 없는 것으로 표기 | 실제 옵션 누락 |

따라서 README/가이드 제목을 다음 중 하나로 바꾸는 것을 권장한다.

- `HACKHUB LAB 지원 명령어·옵션 가이드`
- `HACKHUB LAB 시뮬레이터 지원 범위 및 출력 규칙`

문서에 적힌 일부 옵션만 구현한다면 “전체 옵션”이나 “Linux terminal 완벽 복제”라는 표현을 사용하면 안 된다.

---

# 9. 시뮬레이터의 실제 동작을 맞추기 위한 구현 기준

이 보고서는 단순히 help 목록을 늘리는 것이 아니라 다음 parser/renderer 규칙을 요구한다.

1. **명령별 parser:** 하나의 공통 문자열 `includes()` 판정으로 모든 명령을 처리하지 말 것. 각 명령의 옵션/인수 schema를 별도로 둔다.
2. **인수 필수 여부:** `-p`, `-n`, `-u`, `--since`, `--format` 등 값이 필요한 옵션 뒤에 값이 없으면 오류를 출력한다.
3. **대소문자 구분:** `-A`와 `-a`, `-S`와 `-s`, `-P`와 `-p`는 서로 다른 옵션일 수 있으므로 반드시 대소문자를 보존한다.
4. **결과 필터:** `-p 80`은 80번 포트만, `grep -c`는 개수만, `-l`은 파일 이름만 표시해야 한다.
5. **출력 형식 변화:** `-j`는 JSON, `-H`는 헤더 제거, `-O`/`-o`는 프로그램별 의미에 맞는 한 줄/형식 변경을 해야 한다.
6. **상태 데이터:** `ps`, `ss`, `lsof`, `systemctl`, `who`, `last`, `df`, `free`는 동일한 공통 문자열을 출력하면 안 된다. 각 명령에 맞는 별도 fixture 구조를 사용한다.
7. **복수 옵션 조합:** `-a -n -p` 등을 순서와 상관없이 파싱하고, 서로 충돌하거나 의존하는 옵션은 실제 규칙대로 처리한다.
8. **도움말:** `help nmap`, `nmap --help`, `help ip`는 그 명령에서 지원하는 옵션만 정확히 출력한다. help에 없는 옵션은 임의로 성공 처리하지 않는다.
9. **기본 동작:** 옵션을 지정하지 않은 경우의 기본값도 명령마다 다르게 구현한다. `ss` 기본 출력, `ping` 기본 횟수, `head/tail` 10줄, `uname` 기본 `-s` 등을 반영한다.
10. **버전 고정:** 시뮬레이터 지원 범위를 명확히 하기 위해 기준 버전을 표시한다. 예: Nmap 7.x, iproute2 특정 release, iputils 특정 release, BIND 9.20, curl 8.x, GNU coreutils 9.x, systemd 255/262 등. 버전을 고정하지 않으면 같은 옵션도 플랫폼별로 다를 수 있다.
11. **시뮬레이션 표기:** 결과 첫 부분과 상태 표시줄에 `SIMULATION · SYNTHETIC FIXTURE · NETWORK DISABLED`를 표시한다. 실제 패킷/프로세스/파일 변경이 있었던 것처럼 기록하지 않는다.
12. **미션과 명령 분리:** 명령 성공과 미션 목표 완료를 분리한다. `-O`가 OS 탐지에 성공했다고 서비스 버전 미션을 통과시키면 안 된다. 미션은 별도의 필요 조건 목록을 기준으로 완료한다.
13. **오류 일관성:** 알 수 없는 옵션, 필수 인수 누락, 인수 값의 형식 오류, 존재하지 않는 파일/경로/서비스, 잘못된 옵션 조합을 서로 다른 오류로 처리한다.
14. **무해한 네트워크 fixture:** `training-target.local`은 브라우저 내 fixture에서만 해석한다. 외부 DNS, curl HTTP 요청, Nmap probe, ping/traceroute packet은 생성하지 않는다.
15. **자체 명령 구분:** `scope-check`, `web-audit`, `backdoor-hunt` 등은 HACKHUB built-in 명령임을 help에 표시하고 표준 Linux 명령어로 위장하지 않는다.

---

# 10. 핵심 출력 예시의 올바른 설계

아래는 실제 호스트를 조회한 결과가 아니라, 옵션별 의미를 확인하기 위한 **가상 fixture 출력 규칙**이다.

### Nmap

| 입력 옵션 차이 | fixture 출력 차이 |
|---|---|
| 기본 Nmap | 기본 포트 선택에 대한 STATE/SERVICE 열 |
| `-sV` 추가 | 버전 탐지된 서비스의 VERSION 열 추가 |
| `-O` 추가 | 별도 OS detection 섹션 추가. VERSION을 만들지 않음 |
| `-p 80` | 포트 80만 선택 |
| `-p 22,80,443` | 세 포트만 선택 |
| `-p-` | 전체 포트 범위 선택. fixture에 없는 port는 임의 생성 금지 |
| `-sn` | host discovery 결과만, PORT 표 없음 |
| `-sL` | 대상 목록, port 표 없음 |
| `-A` | OS+version+default script+traceroute 섹션 |

### ip / ss / grep / curl

| 입력 | fixture 출력 차이 |
|---|---|
| `ip -br a` | 주소/링크 요약 표 |
| `ip -j -p a` | 동일 데이터의 들여쓰기된 JSON |
| `ss -tuln` | TCP+UDP listening 소켓만, 숫자 주소 |
| `ss -a -n` | listening/non-listening 전체 소켓, 숫자 주소 |
| `grep -n PATTERN FILE` | 줄 번호+매칭 줄 |
| `grep -c PATTERN FILE` | 일치하는 줄의 숫자 하나 |
| `grep -v PATTERN FILE` | 일치하지 않는 줄만 |
| `curl -I URL` | HTTP status/response headers만, body 없음 |
| `curl -i URL` | 헤더와 body |
| `curl -s URL` | progress/diagnostic 숨김, 요청한 body는 유지 |

### 로그/시스템

| 입력 | fixture 출력 차이 |
|---|---|
| `journalctl -p warning` | warning 이상 중요도의 이벤트 |
| `journalctl -u nginx.service` | nginx unit 관련 로그 |
| `journalctl -r` | 최신 로그부터 |
| `ps aux` | BSD user-oriented process list |
| `ps -p 610 -o pid,comm,%cpu` | PID 610과 지정 컬럼만 |
| `lsof -iTCP` | Internet TCP socket 파일 |
| `lsof -P -n` | port/IP를 숫자로 표시 |
| `lsof -a -p 610 -u app` | PID와 사용자 조건을 모두 만족하는 항목만 |
| `df -h` | 1024 기반 사람이 읽는 단위 |
| `df -H` | 1000 기반 SI 단위 |
| `free -w` | buffers/cache 별도 컬럼 |
| `free -t` | total 행 추가 |

---

# 11. 공식 참고 문서

아래는 명령별 의미를 대조할 때 사용한 공식 프로젝트 문서/매뉴얼이다. 문서 페이지의 최신 내용은 각 도구 버전에 따라 달라질 수 있다.

## 네트워크

- Nmap 옵션 요약: https://nmap.org/book/man-briefoptions.html
- Nmap Host Discovery: https://nmap.org/book/man-host-discovery.html
- Nmap Version Detection: https://nmap.org/book/man-version-detection.html
- Nmap OS Detection: https://nmap.org/book/osdetect-usage.html
- Nmap Port Specification: https://nmap.org/book/man-port-specification.html
- Nmap output / --open / --packet-trace: https://nmap.org/book/man-output.html
- iproute2 `ip(8)`: https://man7.org/linux/man-pages/man8/ip.8.html
- iproute2 `ss(8)`: https://man7.org/linux/man-pages/man8/ss.8.html
- net-tools `netstat(8)`: https://man7.org/linux/man-pages/man8/netstat.8.html
- iputils `ping(8)`: https://man.archlinux.org/man/core/iputils/ping.8.en
- Linux `traceroute(8)`: https://man7.org/linux/man-pages/man8/traceroute.8.html

## DNS / HTTP

- BIND 9 manual pages (`dig`, `host`, `nslookup`): https://bind9.readthedocs.io/en/stable/manpages.html
- Debian `whois(1)`: https://manpages.debian.org/trixie/whois/whois.1.en.html
- curl official man page: https://curl.se/docs/manpage.html

## 시스템 / 로그 / 방화벽

- systemd `journalctl`: https://www.freedesktop.org/software/systemd/man/latest/journalctl
- systemd `systemctl`: https://www.freedesktop.org/software/systemd/man/latest/systemctl
- GNU grep manual: https://www.gnu.org/software/grep/manual/grep.html
- Ubuntu UFW man page: https://manpages.ubuntu.com/manpages/noble/man8/ufw.8.html
- iptables(8): https://man7.org/linux/man-pages/man8/iptables.8.html
- Fail2ban client manual: https://github.com/fail2ban/fail2ban/blob/master/man/fail2ban-client.1
- procps-ng `ps(1)`: https://man7.org/linux/man-pages/man1/ps.1.html
- lsof options: https://github.com/lsof-org/lsof/blob/master/docs/options.md
- util-linux `last(1)`: https://man7.org/linux/man-pages/man1/last.1.html
- `who(1)`: https://man7.org/linux/man-pages/man1/who.1.html
- GNU Coreutils manual: https://www.gnu.org/software/coreutils/manual/coreutils.html
- procps-ng `free(1)`: https://github.com/procps-ng/procps/blob/master/man/free.1
- procps-ng `uptime(1)`: https://man7.org/linux/man-pages/man1/uptime.1.html
- Bash Reference Manual (`cd`, `history`): https://www.gnu.org/software/bash/manual/bash.html

---

## 최종 결론

**v9 가이드의 일부 옵션 이름이 맞는 것과, HACKHUB의 실행 결과가 실제 프로그램과 같은 것은 별개의 문제다.**

HACKHUB는 브라우저 내 안전한 시뮬레이터이므로 실제 Linux 프로그램을 실행하지 않는다. 따라서 목표는 “실제 프로그램과 동일한 네트워크/시스템 효과”가 아니라 다음 세 가지를 충족하는 것이다.

1. 실제 프로그램의 명령 문법·옵션 의미·필수 인수와 일치한다.
2. 각 옵션을 입력했을 때 해당 기능에 맞는 출력 형식·필터·상태만 변화한다.
3. 결과는 합성 데이터라고 분명히 표시하고 실제 네트워크/시스템 변경이 일어난 것처럼 속이지 않는다.

이 기준으로 보면 현재 v9는 **수정할 부분이 분명히 있으며**, 특히 옵션 parser와 결과 renderer를 명령별로 분리해야 실제 터미널에 가까운 결과를 만들 수 있다.