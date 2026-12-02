# HACKHUB LAB v11 테스트 결과

## 실행 환경 및 검사

- Node.js 기반 VM 테스트로 `script.js`, `engine-v11.js`, `workflow-v11.js`를 불러와 고정 합성 데이터를 검증했습니다.
- `node --check script.js`, `node --check engine-v11.js`, `node --check workflow-v11.js`: 통과
- `node tests/run-all.js`: 전체 7개 테스트 스위트 통과

## 개별 테스트 결과

| 테스트 파일 | 결과 |
|---|---:|
| `verify-smoke.js` | 초기 화면과 경로 선택 마크업 통과 |
| `verify-core.js` | 핵심 시나리오 assertion 42개 통과; 화이트햇 흐름 27개 명령 실행 |
| `verify-expanded.js` | 확장 테스트 그룹 32개 통과 |
| `verify-options.js` | 옵션 카탈로그 샘플 331개 검사, 예상 밖 오류 0개; `date -s` 1개는 안전 정책상 의도적 거부 |
| `verify-workflows.js` | 화이트햇 사용자 정의 옵션, 보고서, 블랙햇 분석 옵션 및 잘못된 값 검사 통과 |
| `verify-incident.js` | 가상 사고 대응 순서, 날짜 파일, 안전한 날짜 제한, `ip -iec` 통과 |
| `verify-semantics.js` | 의미/출력 회귀 테스트 그룹 31개 통과 |

## 현재 카탈로그 통계

- 명령 카탈로그: 62개
- 옵션 정의: 407개
- 명령별 옵션 표기 수(별칭 포함): 455개
- 카탈로그 중복 별칭은 서로 다른 명령에서 같은 옵션 문자가 쓰일 수 있으므로 전역 중복만으로 오류 판정하지 않습니다. 옵션은 명령별로 해석합니다.

## 해석 시 주의

- `verify-options.js`의 331개 항목은 각 지원 옵션 정의에 대표 인수와 기본 명령 인수를 붙여 실행해 보는 파서 스모크 테스트입니다. 이 숫자를 옵션별 완전 기능 검증 개수로 해석하면 안 됩니다.
- 의미가 다른 옵션과 출력 차이는 `verify-semantics.js`, `verify-expanded.js`, `verify-core.js`, `verify-workflows.js`, `verify-incident.js`에서 개별 시나리오로 확인합니다.
- `verify-smoke.js`는 Node VM에서 앱 초기화와 마크업을 확인합니다. 실제 Chromium 화면 캡처, 모바일 브라우저, 보조기술/접근성 테스트는 아닙니다.
- 모든 검사 데이터는 브라우저 시뮬레이터의 합성 fixture입니다. 실제 Linux 배포판·프로그램·커널을 실행하거나 네트워크 트래픽을 보내지 않았습니다.

## 실행 방법

프로젝트 루트에서:

```bash
node tests/run-all.js
```