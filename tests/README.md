# HACKHUB LAB tests

Node.js 22 이상, 저장소 루트에서 실행합니다.

```bash
node tests/runtime-regression.js
node tests/compatibility-smoke.js
```

- `runtime-regression.js`: 앱의 실제 명령 실행 함수를 VM에서 호출해 화이트햇·블랙햇 메뉴 예제와 주요 출력·오류 동작을 검사합니다. DOM 렌더링은 건너뛰며 실제 OS·파일·네트워크에는 접근하지 않습니다.
- `compatibility-smoke.js`: JavaScript 문법과 최근 수정 코드의 회귀 조건을 검사합니다.

이 검사는 지원되는 대표 사례의 회귀 검사입니다. 실제 Linux 도구 전체와의 완전한 호환성이나 브라우저 E2E를 인증하는 테스트는 아닙니다.
