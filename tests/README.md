# HACKHUB LAB tests

Node.js 22 이상, 저장소 루트에서 실행합니다.

```bash
node tests/runtime-regression.js
node tests/compatibility-smoke.js
```

- `runtime-regression.js`: 브라우저 DOM 초기 렌더링을 생략하고 앱의 실제 명령 처리 함수를 Node.js VM에서 호출합니다. 화이트햇·블랙햇 메뉴 예제 96개와 현재 옵션 카탈로그의 각 옵션을 개별로 실행하며, Nmap 옵션 조합별 출력 차이와 주요 JSON·오류 상태를 검사합니다.
- `compatibility-smoke.js`: JavaScript 문법 및 최근 수정 구간의 소스 회귀 조건을 검사합니다.

**검사 한계:** 옵션별 단독 실행 검사는 옵션 파싱·명령 처리 연결과 예외 여부를 확인합니다. 모든 옵션 조합의 결과가 실제 Linux 버전별 동작과 동일한지 검증하는 것은 아닙니다. 두 테스트 모두 고정된 합성 데이터만 사용하며 실제 OS, 파일, DNS, HTTP 또는 네트워크에 접근하지 않습니다.
