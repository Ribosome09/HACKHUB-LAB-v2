# HACKHUB LAB v11 — 테스트 결과

검사 기준: 2026-12-03

## 자동 검사

GitHub Actions는 다음을 실행합니다.

- `node --check script.js`
- `node --check engine-v11.js`
- `node --check workflow-v11.js`
- `node --check tests/runtime-regression.js`
- `node --check tests/compatibility-smoke.js`
- `node tests/runtime-regression.js`
- `node tests/compatibility-smoke.js`
- GitHub Pages 배포

## runtime-regression 검사 범위

- 화이트햇·블랙햇 메뉴 예제 96개를 앱의 실제 `runSimulatedCommand` 함수에 전달
- 옵션 카탈로그에 등록된 각 옵션을 독립적으로 구성해 한 번씩 실행하고, 옵션 파싱 오류·예외·명령 미등록 오류를 검사
- Nmap `-sV`, `-sV -p 80`, `-p 80`, `-F`, `-r`, `--version-light`, `--version-all`, 인수 없는 실행 결과 차이를 검증
- 명령 실행 중 예외 발생 여부, 결과 구조, 알 수 없는 명령으로 잘못 분류되는지 검사
- Nmap·ping·traceroute·DNS 조회에서 훈련 대상 IP가 동일하게 표시되는지 검사
- ip JSON 출력의 파싱 가능 여부
- dig `+short`, journalctl `-o cat`의 데이터 전용 출력
- curl silent 실패, grep 파일 오류, netstat 잘못된 인수, cd 다중 인수 오류 처리
- 모든 출력은 가상 fixture를 사용하며 실제 네트워크나 OS에 접근하지 않음

## compatibility-smoke 검사 범위

옵션 파서와 최근 수정 구간의 소스 회귀 조건을 확인합니다. 이 검사는 문자열·코드 구조를 확인하는 smoke test이며 전체 의미 검증은 아닙니다.

## 중요 제한

테스트 PASS는 메뉴 예제와 옵션별 단독 호출 및 별도 의미 검증 항목이 통과했다는 뜻입니다. 옵션을 각각 단독 실행하는 것과 모든 조합을 검증하는 것은 다릅니다. 모든 Linux 옵션 조합, 모든 버전별 동작, 실제 Chrome/Edge/모바일 렌더링, 실제 운영체제와의 완전한 동일성을 보증하지 않습니다. HACKHUB LAB은 고정된 합성 데이터를 사용하는 학습용 시뮬레이터입니다. 화면의 버전·서비스 값도 해당 fixture의 예시값이지 외부 호스트에서 수집한 현재 결과가 아닙니다.

## 로컬 실행

Node.js 22 이상에서 저장소 루트 기준:

```bash
node --check script.js
node --check engine-v11.js
node --check workflow-v11.js
node --check tests/runtime-regression.js
node --check tests/compatibility-smoke.js
node tests/runtime-regression.js
node tests/compatibility-smoke.js
```

실행 결과를 확인한 뒤 GitHub Actions의 배포 성공 여부도 확인하세요.

## 2026-12-03 호환성 수정 회귀 결과

최근 GitHub Actions 실행에서 다음 검사가 통과했습니다.

- 메뉴 예제: 96개
- 등록 옵션별 단독 실행: 408개
- Nmap 옵션별 결과 차이와 공통 훈련 대상 주소
- ip JSON, dig +short, journalctl -o cat 출력
- curl silent 실패, grep 파일 오류 및 no-match 종료 상태
- Nmap TCP+UDP 혼합 상태, lsof -i 필터
- systemctl 상태 조회, ufw 앱 프로필 조회, iptables 테이블별 fixture
- ip show dev IFACE 및 잘못된 객체/하위 명령 오류
- JavaScript 구문 검사 및 소스 호환성 스모크 검사

**결과 해석:** 이 테스트는 등록한 기능과 회귀 사례가 현재 HACKHUB 엔진에서 일관되게 동작하는지 확인합니다. 408개 옵션 단독 테스트는 모든 옵션 조합을 테스트한 것이 아닙니다. 실제 Linux 바이너리와의 완전한 동등성, 커널·배포판별 차이, 브라우저 E2E 또는 실제 네트워크 결과를 보증하지 않습니다. 모든 네트워크·시스템 데이터는 고정 합성 fixture입니다.


## 2026-12-07 follow-up compatibility batch

New regression cases cover Nmap omitted range endpoints, explicit port zero, stored service-name wildcards, protocol-qualified exclusions, scan-family filtering, and IP-protocol exclusions in `-sO`. lsof now covers bracketed IPv6 selectors, service names and repeated `-i` selectors. systemctl status queries model success/failure results and `--quiet`. iproute2 neighbor-get validates the complete selector. The ss default-selection description matches the returned fixture rows. HACKHUB workflow status counts `fixture-passed` retests.

Validation remains fixture-only; it does not run native tools, send packets, contact remote hosts, or verify real remediation.


## 2026-12-07 추가 회귀 검사 배치

추가한 검사: curl 반복 `-d`, `-G`, 다중 URL 순차 fixture 및 종료 상태, grep `-e`/`-f`·문맥 그룹·`-o` 결합, ls 단일/복수/재귀 헤더, ip route get 추가 인수 거부.

현재 GitHub Actions 기록에서 등록 옵션 단독 실행은 **408개**입니다. 이는 옵션 조합 408개가 아니며, 조합별 의미 검사는 전용 회귀 사례에 한정됩니다.


추가 ss 검사: state + port AND, port OR 그룹, src/dst 주소 일치, 포트 범위 오류, 끝에 연산자가 남는 불완전 필터를 확인합니다. 괄호 포함 전체 iproute2 필터 문법은 지원 범위 밖입니다.
