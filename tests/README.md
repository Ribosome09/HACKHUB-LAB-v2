# HACKHUB LAB v11 테스트 안내

이 저장소의 GitHub Pages 배포에는 실행 앱과 버전·검증 보고서를 포함합니다.

전체 자동화 검증 스크립트는 원본 `HACKHUB_LAB_v11.zip`의 `tests/` 폴더에 포함되어 있습니다. 로컬 원본 프로젝트에서 Node.js를 설치한 뒤 프로젝트 루트에서 `node tests/run-all.js`를 실행하면 7개 테스트 스위트를 순서대로 실행합니다.

검증 결과 요약은 저장소 루트의 `TEST_RESULTS.md`를 참고하세요. 이 테스트는 Node.js VM의 합성 데이터 검증이며 실제 Linux 시스템이나 네트워크에서 실행한 결과가 아닙니다.
