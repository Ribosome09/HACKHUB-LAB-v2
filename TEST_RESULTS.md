# HACKHUB LAB v11 — 현재 테스트 결과

검사 기준일: 2026-12-03

## GitHub Actions 자동 검사

- `node --check script.js` — PASS
- `node --check engine-v11.js` — PASS
- `node --check workflow-v11.js` — PASS
- `node --check tests/compatibility-smoke.js` — PASS
- `node tests/compatibility-smoke.js` — PASS
- GitHub Pages 배포 — PASS

검사 실행: [GitHub Actions](https://github.com/Ribosome09/HACKHUB-LAB-v2/actions)

## 검사 범위

현재 자동 검사는 다음 항목의 소스 회귀 여부와 문법을 확인한다.

- ip 옵션 재귀 처리 제거 및 JSON 출력
- Nmap TCP/UDP 조합, IP 프로토콜 번호 선택, 포트 지정자
- ss 상태·포트 필터
- curl 실패 상태와 다중 URL 제한
- dig +short 출력
- grep 패턴·파일 인수와 오류 상태
- df 다중 경로 선택
- IPv6 traceroute fixture
- ps 정렬 방향, systemctl 상태 메타데이터
- 셸 다중 경로 처리
- 워크플로 재점검·증거·프로필 검증

## 중요 제한

이 테스트는 정적 검사와 브라우저 시뮬레이터의 회귀 확인용 smoke test다. 실제 Nmap, Linux 커널, iproute2, curl, GNU grep, systemd를 실행하지 않으며 실제 네트워크 패킷도 보내지 않는다.

따라서 PASS는 **현재 추가된 검사 항목이 통과했다는 뜻**이지, 실제 도구의 전체 옵션과 완전히 동일하거나 모든 브라우저 동작이 검증되었다는 뜻은 아니다. 전체 명령·옵션 조합, 모바일 브라우저의 키보드/스크롤, 실제 도구 버전별 차이는 별도 테스트가 필요하다.

## 로컬 재실행

Node.js 22 이상에서 저장소 루트 기준:

```bash
node --check script.js
node --check engine-v11.js
node --check workflow-v11.js
node --check tests/compatibility-smoke.js
node tests/compatibility-smoke.js
```
