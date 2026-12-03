/*
 * HACKHUB LAB v11
 * 학습용 보안 시뮬레이터입니다.
 * 아래 명령들은 브라우저 안에서 준비된 더미 데이터만 보여줍니다.
 * 실제 네트워크 연결, 포트 스캔, 로그인 시도, 파일 읽기/변경, 시스템 명령 실행은 하지 않습니다.
 */
"use strict";

const LAB_HOST = "training-target.local";
const LAB_IP = "192.0.2.10"; // RFC 5737 TEST-NET-1: fixed documentation-only target for every simulator command.

/* ===================== COMMAND LIBRARY ===================== */
const COMMANDS_WHITE = [
  { name: "ip", category: "네트워크", desc: "IP 주소·네트워크 인터페이스 확인", example: "ip -br a", usage: "ip -br a | ip -a addr show | ip -j -p addr show | ip route show" },
  { name: "nmap", category: "자산 진단", desc: "허가된 실습 대상의 포트·서비스 정보 확인(가상 실행)", example: "nmap -sV -p- training-target.local", usage: "nmap -sV -p- training-target.local | nmap -sV -p 22,80,443 training-target.local" },
  { name: "ss", category: "네트워크", desc: "열린 소켓과 대기 중인 서비스 확인", example: "ss -tuln", usage: "ss -tuln" },
  { name: "netstat", category: "네트워크", desc: "네트워크 연결 상태 확인", example: "netstat -tuln", usage: "netstat -tuln" },
  { name: "ping", category: "네트워크", desc: "연결 지연 및 응답 여부 확인(가상 실행)", example: "ping -c 4 training-target.local", usage: "ping -c 4 training-target.local" },
  { name: "traceroute", category: "네트워크", desc: "목적지까지의 경로 확인(가상 실행)", example: "traceroute training-target.local", usage: "traceroute training-target.local" },
  { name: "dig", category: "DNS", desc: "DNS 레코드 조회(가상 데이터)", example: "dig training-target.local A", usage: "dig training-target.local A" },
  { name: "curl", category: "웹 진단", desc: "HTTP 응답 헤더 확인(가상 실행)", example: "curl -I https://training-target.local", usage: "curl -I https://training-target.local" },
  { name: "journalctl", category: "로그", desc: "시스템 경고 로그 확인(읽기 전용 예시)", example: "journalctl -p warning -n 20", usage: "journalctl -p warning -n 20" },
  { name: "grep", category: "로그", desc: "로그의 특정 문구 검색(가상 로그 데이터)", example: "grep \"Failed password\" /var/log/auth.log", usage: "grep \"Failed password\" /var/log/auth.log" },
  { name: "ufw", category: "방화벽", desc: "방화벽 상태와 규칙 확인", example: "ufw status verbose", usage: "ufw status verbose" },
  { name: "iptables", category: "방화벽", desc: "방화벽 규칙 목록 확인(가상 데이터)", example: "iptables -S", usage: "iptables -S" },
  { name: "systemctl", category: "시스템", desc: "실패한 서비스 상태 확인", example: "systemctl --failed", usage: "systemctl --failed" },
  { name: "last", category: "계정 감사", desc: "최근 로그인 이력 확인(가상 데이터)", example: "last -n 10", usage: "last -n 10" },
  { name: "who", category: "계정 감사", desc: "현재 로그인 사용자 확인(가상 데이터)", example: "who", usage: "who" },
  { name: "fail2ban-client", category: "방어", desc: "자동 차단 상태 확인(가상 데이터)", example: "fail2ban-client status", usage: "fail2ban-client status" },
  { name: "ps", category: "시스템", desc: "실행 중인 프로세스 목록 확인", example: "ps aux", usage: "ps aux" },
  { name: "lsof", category: "네트워크", desc: "네트워크 소켓을 사용하는 프로세스 확인(가상 데이터)", example: "lsof -i -P -n", usage: "lsof -i -P -n" },
  { name: "df", category: "시스템", desc: "파일 시스템 사용량 확인(가상 데이터)", example: "df -h", usage: "df -h" },
  { name: "free", category: "시스템", desc: "메모리 사용량 확인(가상 데이터)", example: "free -h", usage: "free -h" },
  { name: "uptime", category: "시스템", desc: "시스템 가동 시간과 부하 확인(가상 데이터)", example: "uptime", usage: "uptime" },
  { name: "backdoor-hunt", category: "침해 탐지", desc: "가상 백도어·비인가 서비스 흔적 조사", example: "backdoor-hunt", usage: "backdoor-hunt" },
  { name: "isolate-host", category: "사고 대응", desc: "실습 시나리오의 호스트 격리 상태 변경", example: "isolate-host", usage: "isolate-host" },
  { name: "quarantine-service", category: "사고 대응", desc: "의심 서비스 격리 상태 변경", example: "quarantine-service", usage: "quarantine-service" },
  { name: "rotate-credentials", category: "사고 대응", desc: "훈련 계정 인증정보 교체 상태 기록", example: "rotate-credentials", usage: "rotate-credentials" },
  { name: "integrity-check", category: "무결성", desc: "샘플 파일 무결성 기준 비교", example: "integrity-check", usage: "integrity-check" },
  { name: "restore-snapshot", category: "복구", desc: "모든 대응 조건 확인 후 깨끗한 스냅샷 복구", example: "restore-snapshot", usage: "restore-snapshot" },
  { name: "incident-report", category: "보고서", desc: "백도어 사고 대응 결과 보고서", example: "incident-report", usage: "incident-report" },
  { name: "pwd", category: "셸 기본", desc: "가상 작업 디렉터리 출력", example: "pwd", usage: "pwd" },
  { name: "ls", category: "셸 기본", desc: "가상 디렉터리 목록 표시", example: "ls -la", usage: "ls -la" },
  { name: "cd", category: "셸 기본", desc: "가상 작업 디렉터리 이동", example: "cd /var/log", usage: "cd /var/log" },
  { name: "cat", category: "셸 기본", desc: "훈련용 가상 파일 내용 읽기", example: "cat /var/log/auth.log", usage: "cat /var/log/auth.log" },
  { name: "head", category: "셸 기본", desc: "가상 파일 앞부분 표시", example: "head -n 5 /var/log/auth.log", usage: "head -n 5 /var/log/auth.log" },
  { name: "tail", category: "셸 기본", desc: "가상 파일 뒷부분 표시", example: "tail -n 5 /var/log/auth.log", usage: "tail -n 5 /var/log/auth.log" },
  { name: "tree", category: "셸 기본", desc: "가상 실습 디렉터리 구조 표시", example: "tree /opt/lab", usage: "tree /opt/lab" },
  { name: "whoami", category: "셸 기본", desc: "현재 가상 사용자 확인", example: "whoami", usage: "whoami" },
  { name: "hostname", category: "셸 기본", desc: "가상 호스트 이름 확인", example: "hostname", usage: "hostname" },
  { name: "uname", category: "셸 기본", desc: "가상 커널 정보 확인", example: "uname -a", usage: "uname -a" },
  { name: "id", category: "셸 기본", desc: "가상 사용자·그룹 ID 확인", example: "id", usage: "id" },
  { name: "history", category: "셸 기본", desc: "현재 터미널 명령 기록 표시", example: "history", usage: "history" },
  { name: "date", category: "셸 기본", desc: "훈련 환경 시각 표시", example: "date", usage: "date" },
  { name: "report", category: "보고서", desc: "전체 단계 완료 후 모의해킹 보고서 생성", example: "report --format markdown", usage: "report --format markdown" },

  { name: "scope-check", category: "사전 승인", desc: "대상·허용 범위·금지 항목·연락 절차 확인", example: "scope-check --target training-target.local --approval approved", usage: "scope-check --target training-target.local --approval approved" },
  { name: "asset-inventory", category: "자산 조사", desc: "승인된 범위 안의 가상 자산 목록 정리", example: "asset-inventory --scope approved", usage: "asset-inventory --scope approved" },
  { name: "service-review", category: "서비스 점검", desc: "서비스 목록과 외부 공개 필요성 검토", example: "service-review --profile baseline", usage: "service-review --profile baseline" },
  { name: "web-audit", category: "웹 보안 점검", desc: "헤더·쿠키·폼·API 보안 설정을 안전한 샘플로 확인", example: "web-audit --profile baseline", usage: "web-audit --profile baseline" },
  { name: "tls-audit", category: "암호화 점검", desc: "가상 TLS 버전·인증서·암호군 설정 검토", example: "tls-audit --host training-target.local", usage: "tls-audit --host training-target.local" },
  { name: "access-review", category: "인증·권한 점검", desc: "계정 정책·역할·세션 만료 설정 확인", example: "access-review --profile baseline", usage: "access-review --profile baseline" },
  { name: "input-review", category: "입력 검증 점검", desc: "입력값 검증·출력 인코딩 설계 검토(비파괴 샘플)", example: "input-review --profile baseline", usage: "input-review --profile baseline" },
  { name: "api-review", category: "API·비즈니스 로직", desc: "API 역할 경계·객체 소유권·업무 규칙을 고정 데이터로 검토", example: "api-review --profile baseline", usage: "api-review --profile baseline" },
  { name: "vuln-review", category: "취약점 검토", desc: "실행형 공격 없이 구성·버전·정책 증거로 취약점 후보 분류", example: "vuln-review --profile baseline", usage: "vuln-review --profile baseline" },
  { name: "evidence-collect", category: "증거 수집", desc: "발견 항목의 가상 로그·화면·기준값을 증거 목록에 기록", example: "evidence-collect --finding WEB-001", usage: "evidence-collect --finding WEB-001" },
  { name: "finding-add", category: "보고서 작성", desc: "취약점 발견 사항과 심각도·영향·근거 등록", example: "finding-add --id WEB-001 --severity medium", usage: "finding-add --id WEB-001 --severity medium" },
  { name: "remediation-plan", category: "개선 권고", desc: "발견 사항에 대한 수정 권고와 담당 항목 작성", example: "remediation-plan --finding WEB-001", usage: "remediation-plan --finding WEB-001" },
  { name: "retest", category: "재점검", desc: "개선 후 동일 기준의 가상 재점검 수행", example: "retest --finding WEB-001", usage: "retest --finding WEB-001" },
  { name: "assessment-status", category: "진행 관리", desc: "모의해킹 프로젝트 단계별 진행 상태 표시", example: "assessment-status", usage: "assessment-status" }
];

const COMMANDS_BLACK = [
  { name: "nmap", category: "정찰 흔적", desc: "가상 자산의 서비스 노출 정보를 관찰", example: "nmap -sV -p 22,80,443 training-target.local", usage: "nmap -sV -p 22,80,443 training-target.local" },
  { name: "ip", category: "환경 정보", desc: "실습 장비의 네트워크 주소 정보 확인", example: "ip -br a", usage: "ip -br a | ip -a addr show | ip -j -p addr show | ip route show" },
  { name: "ss", category: "서비스 관찰", desc: "가상 시스템의 대기 포트 확인", example: "ss -tuln", usage: "ss -tuln" },
  { name: "dig", category: "DNS 정보", desc: "도메인 이름과 DNS 응답 관계 관찰", example: "dig training-target.local A", usage: "dig training-target.local A" },
  { name: "whois", category: "공개 정보", desc: "도메인 등록 정보가 어떤 항목인지 학습(가상 결과)", example: "whois training-target.local", usage: "whois training-target.local" },
  { name: "traceroute", category: "경로 관찰", desc: "가상 네트워크 경로 확인", example: "traceroute training-target.local", usage: "traceroute training-target.local" },
  { name: "curl", category: "웹 관찰", desc: "웹 응답 헤더를 읽고 노출 정보를 확인(가상 결과)", example: "curl -I https://training-target.local", usage: "curl -I https://training-target.local" },
  { name: "fingerprint", category: "기술 식별", desc: "가상 웹 기술 스택의 노출 정보를 분류", example: "fingerprint training-target.local", usage: "fingerprint training-target.local" },
  { name: "webobserve", category: "웹 관찰", desc: "웹 보안 헤더와 응답 정보를 읽기 전용으로 관찰", example: "webobserve --headers training-target.local", usage: "webobserve --headers training-target.local" },
  { name: "auth-audit", category: "인증 분석", desc: "가상 인증 이벤트의 이상 패턴 요약", example: "auth-audit --summary", usage: "auth-audit --summary" },
  { name: "mail-inspect", category: "메일 분석", desc: "제공된 샘플 메일의 의심 징후 분석", example: "mail-inspect sample.eml", usage: "mail-inspect sample.eml" },
  { name: "ioc-check", category: "위협 분석", desc: "훈련용 IOC 목록과 가상 이벤트 비교", example: "ioc-check --dataset training", usage: "ioc-check --dataset training" },
  { name: "timeline", category: "사고 분석", desc: "가상 보안 이벤트 타임라인 정리", example: "timeline --last 24h", usage: "timeline --last 24h" },
  { name: "nslookup", category: "DNS 정보", desc: "DNS 이름 조회 결과 관찰(가상 데이터)", example: "nslookup training-target.local", usage: "nslookup training-target.local" },
  { name: "host", category: "DNS 정보", desc: "도메인의 주소 레코드 확인(가상 데이터)", example: "host training-target.local", usage: "host training-target.local" },
  { name: "event-view", category: "사고 분석", desc: "최근 가상 보안 이벤트 목록 확인", example: "event-view --recent", usage: "event-view --recent" },
  { name: "log-correlate", category: "사고 분석", desc: "관련 이벤트를 시간·출처 기준으로 연결", example: "log-correlate --window 1h", usage: "log-correlate --window 1h" },
  { name: "backdoor-lifecycle", category: "백도어 개념 실습", desc: "실행 불가능한 가상 백도어 사고 단계와 관측 흔적 학습", example: "backdoor-lifecycle", usage: "backdoor-lifecycle" },
  { name: "persistence-indicators", category: "흔적 분석", desc: "비인가 지속성 징후의 샘플 로그 확인(구현·설치 기능 없음)", example: "persistence-indicators", usage: "persistence-indicators" },
  { name: "command-channel-model", category: "통신 흔적 분석", desc: "가상 명령 통신 패턴의 방어 측 관측 지표 학습", example: "command-channel-model", usage: "command-channel-model" },
  { name: "impact-assess", category: "영향 분석", desc: "가상 침해 시나리오의 영향 범위 분류", example: "impact-assess", usage: "impact-assess" },
  { name: "pwd", category: "셸 기본", desc: "가상 작업 디렉터리 출력", example: "pwd", usage: "pwd" },
  { name: "ls", category: "셸 기본", desc: "가상 디렉터리 목록 표시", example: "ls -la", usage: "ls -la" },
  { name: "cd", category: "셸 기본", desc: "가상 작업 디렉터리 이동", example: "cd /var/log", usage: "cd /var/log" },
  { name: "cat", category: "셸 기본", desc: "훈련용 가상 파일 내용 읽기", example: "cat /var/log/auth.log", usage: "cat /var/log/auth.log" },
  { name: "head", category: "셸 기본", desc: "가상 파일 앞부분 표시", example: "head -n 5 /var/log/auth.log", usage: "head -n 5 /var/log/auth.log" },
  { name: "tail", category: "셸 기본", desc: "가상 파일 뒷부분 표시", example: "tail -n 5 /var/log/auth.log", usage: "tail -n 5 /var/log/auth.log" },
  { name: "tree", category: "셸 기본", desc: "가상 실습 디렉터리 구조 표시", example: "tree /opt/lab", usage: "tree /opt/lab" },
  { name: "whoami", category: "셸 기본", desc: "현재 가상 사용자 확인", example: "whoami", usage: "whoami" },
  { name: "hostname", category: "셸 기본", desc: "가상 호스트 이름 확인", example: "hostname", usage: "hostname" },
  { name: "uname", category: "셸 기본", desc: "가상 커널 정보 확인", example: "uname -a", usage: "uname -a" },
  { name: "id", category: "셸 기본", desc: "가상 사용자·그룹 ID 확인", example: "id", usage: "id" },
  { name: "history", category: "셸 기본", desc: "현재 터미널 명령 기록 표시", example: "history", usage: "history" },
  { name: "date", category: "셸 기본", desc: "훈련 환경 시각 표시", example: "date", usage: "date" },
  { name: "report", category: "보고서", desc: "시스템 침해 시나리오 분석 보고서", example: "report --format markdown", usage: "report --format markdown" },

  { name: "intrusion-model", category: "시스템 침해 흐름", desc: "가상 시스템 장악 시나리오의 단계를 관찰자 관점으로 학습", example: "intrusion-model --phase recon", usage: "intrusion-model --phase recon | initial-access | privilege-change | persistence | command-channel | impact" },
  { name: "system-map", category: "시스템 구조", desc: "가상 운영체제·서비스·계정·데이터 구성도 확인", example: "system-map --detail", usage: "system-map --detail" },
  { name: "access-path-model", category: "접근 경로 분석", desc: "취약한 접근 통제 상황을 합성 이벤트로 분석", example: "access-path-model --case weak-boundary", usage: "access-path-model --case weak-boundary" },
  { name: "privilege-indicators", category: "권한 변화 분석", desc: "비정상 권한 변경 감사 흔적 관찰", example: "privilege-indicators --summary", usage: "privilege-indicators --summary" },
  { name: "system-impact", category: "시스템 영향 분석", desc: "가상 시스템 침해가 가용성·무결성·기밀성에 미치는 영향 평가", example: "system-impact --scope training", usage: "system-impact --scope training" }
];

/* ===================== MISSIONS ===================== */
const MISSIONS_WHITE = [
  { id: 1, title: "의뢰 범위와 사전 승인 확인", brief: "화이트햇은 기술 점검 전에 서면 승인, 대상, 허용 시간, 금지 행위, 비상 연락망부터 확인한다.", cmd: "scope-check --target training-target.local --approval approved", root: "scope-check", rule: "scope-check", success: ["[ENGAGEMENT] 승인된 교육용 점검 범위 확인", "TARGET: training-target.local / 192.0.2.10", "ALLOWED: 자산·서비스·웹 설정의 읽기 전용 샘플 점검", "PROHIBITED: 범위 외 시스템, 서비스 거부, 실제 계정 접근, 데이터 변경", "[+] 범위와 규칙을 확인했습니다. 실제 점검은 승인된 자산에서만 진행해야 합니다."] },
  { id: 2, title: "자산 목록과 점검 표면 정리", brief: "승인된 대상의 호스트·서비스·웹 애플리케이션을 목록화하고 점검 대상을 고정한다.", cmd: "asset-inventory --scope approved", root: "asset-inventory", rule: "asset-inventory", success: ["[ASSET INVENTORY] SYNTHETIC SCOPE", "training-target.local · 192.0.2.10 · web application", "admin.training-target.local · 192.0.2.11 · admin portal (sample)", "SCOPE STATUS: approved training assets only", "[+] 자산 목록을 작성했습니다."] },
  { id: 3, title: "네트워크 인터페이스 확인", brief: "분석 장비의 인터페이스와 IP 구성을 확인해 점검 환경을 기록한다.", cmd: "ip -br a", root: "ip", rule: "ip-address", success: ["[NETWORK] Interface summary (SIMULATION)", "lo       UNKNOWN    127.0.0.1/8 ::1/128", "eth0     UP         192.0.2.25/24 2001:db8::25/64", "[+] 분석 장비의 네트워크 구성을 기록했습니다."] },
  { id: 4, title: "서비스 및 포트 정보 확인", brief: "승인된 가상 대상의 포트·서비스·버전을 확인한다. 입력한 옵션에 맞게 결과 범위가 달라진다.", cmd: "nmap -sV -p 22,80,443 training-target.local", root: "nmap", rule: "nmap-service", success: ["[ASSESSMENT] 서비스 식별 결과를 자산 목록과 대조했습니다.", "22/tcp SSH · 80/tcp HTTP · 443/tcp HTTPS (SAMPLE)", "[+] 서비스 노출 항목과 버전 정보를 기록했습니다."] },
  { id: 5, title: "실행 중인 서비스의 필요성 검토", brief: "열린 소켓과 프로세스를 확인하고 외부 공개가 꼭 필요한 서비스인지 검토한다.", cmd: "service-review --profile baseline", root: "service-review", rule: "service-review", success: ["[SERVICE REVIEW] BASELINE", "sshd · 관리망에서만 접근 권장", "nginx · 웹 서비스에 필요", "legacy-sync · 승인 목록에 없어 담당자 확인 필요", "[+] 서비스 목적·소유자·노출 범위를 기록했습니다."] },
  { id: 6, title: "웹 애플리케이션 보안 설정 점검", brief: "보안 헤더·쿠키 속성·폼·API 구성 등 웹 보안 설정을 비파괴 샘플로 확인한다.", cmd: "web-audit --profile baseline", root: "web-audit", rule: "web-audit", success: ["[WEB AUDIT] BASELINE SAMPLE", "X-Content-Type-Options: present", "Content-Security-Policy: missing", "Session cookie Secure: present · HttpOnly: present · SameSite: review", "API authorization test fixture: role boundary requires review", "[+] 웹 설정 점검 항목을 기록했습니다. 실제 요청이나 데이터 변경은 수행하지 않았습니다."] },
  { id: 7, title: "TLS·인증서 구성 점검", brief: "암호화 프로토콜, 인증서 만료, 약한 설정의 존재 여부를 가상 구성 자료로 검토한다.", cmd: "tls-audit --host training-target.local", root: "tls-audit", rule: "tls-audit", success: ["[TLS AUDIT] training-target.local", "TLS 1.2 / TLS 1.3: enabled (sample)", "TLS 1.0 / TLS 1.1: disabled (sample)", "Certificate: training-only certificate · expiry review required", "[+] TLS 구성과 인증서 관리 항목을 기록했습니다."] },
  { id: 8, title: "인증·권한·세션 정책 검토", brief: "계정 정책, 역할 분리, 세션 만료, 입력 검증 원칙을 테스트 계정과 고정 데이터로 검토한다.", cmd: "access-review --profile baseline", root: "access-review", rule: "access-review", success: ["[ACCESS REVIEW] BASELINE", "MFA coverage: 82% (sample) · remaining accounts require review", "Role boundary: analyst / admin separation exists; one sample route needs verification", "Session expiry: 30 minutes (sample)", "[+] 계정·권한·세션 검토 항목을 기록했습니다."] },
  { id: 9, title: "입력 검증·출력 인코딩 점검", brief: "서버 측 입력 검증, 출력 문맥별 인코딩, 오류 메시지 노출 정책을 비파괴 기준으로 확인한다.", cmd: "input-review --profile baseline", root: "input-review", rule: "input-review", success: ["[INPUT REVIEW] BASELINE", "Server-side validation: required on every trust boundary", "Output encoding: context-aware HTML / attribute / URL handling", "Error response: stack traces and internal paths should not be exposed", "[+] 입력 처리 기준을 별도 항목으로 검토했습니다."] },
  { id: 10, title: "API 권한·업무 로직 검토", brief: "역할별 접근 행렬, 객체 소유권, 테넌트 분리, 업무 상태 전이를 고정 데이터와 승인된 테스트 계정 기준으로 검토한다.", cmd: "api-review --profile baseline", root: "api-review", rule: "api-review", success: ["[API / BUSINESS LOGIC REVIEW]", "Role matrix: viewer / analyst / administrator", "Object ownership: owner and tenant boundary require server-side enforcement", "Workflow: state transition and duplicate request controls require evidence", "[+] API 권한과 업무 규칙 검토를 기록했습니다. 실제 API 요청은 전송하지 않았습니다."] },
  { id: 11, title: "취약점 후보 안전 검증", brief: "실제 공격 페이로드를 실행하지 않고 설정·버전·정책 증거만으로 취약점 후보를 분류한다.", cmd: "vuln-review --profile baseline", root: "vuln-review", rule: "vuln-review", success: ["[VULNERABILITY TRIAGE] STATIC EVIDENCE ONLY", "WEB-001 · CSP header missing · MEDIUM candidate", "AUTH-001 · MFA coverage gap · MEDIUM candidate", "SVC-001 · unexpected service metadata · HIGH candidate", "[+] 후보는 확정 취약점이 아닙니다. 영향과 재현 가능성을 승인된 안전한 방법으로 확인해야 합니다."] },
  { id: 12, title: "발견 사항 증거 수집", brief: "관련 설정·로그·기준값을 수집하고 민감정보를 제외한 재현 가능한 증거를 남긴다.", cmd: "evidence-collect --finding WEB-001", root: "evidence-collect", rule: "evidence-collect", success: ["[EVIDENCE] WEB-001", "Captured: response-header fixture · configuration baseline · timestamp", "Integrity: SHA256:TRAINING-EVIDENCE (illustrative)", "Sensitive data: excluded", "[+] 보고서에 필요한 증거가 등록되었습니다."] },
  { id: 13, title: "취약점 발견 사항 작성", brief: "식별자·심각도·영향·근거·범위를 포함해 결과를 추적 가능한 항목으로 작성한다.", cmd: "finding-add --id WEB-001 --severity medium", root: "finding-add", rule: "finding-add", success: ["[FINDING CREATED] WEB-001", "Title: Content-Security-Policy header missing", "Severity: MEDIUM · Evidence: EVIDENCE-WEB-001", "Impact: browser-side content policy is weaker than intended", "[+] 발견 사항을 등록했습니다."] },
  { id: 14, title: "개선 권고 및 수정 계획", brief: "서비스 소유자와 개발팀이 실행할 수 있는 구체적이고 검증 가능한 개선 계획을 만든다.", cmd: "remediation-plan --finding WEB-001", root: "remediation-plan", rule: "remediation-plan", success: ["[REMEDIATION PLAN] WEB-001", "1. 애플리케이션 요구사항에 맞는 CSP 정책 정의", "2. 보고 전용·테스트 환경에서 정책 영향 확인", "3. 운영 적용 승인 및 변경 이력 기록", "4. 담당자·기한·롤백 절차 지정", "[+] 개선 계획을 작성했습니다."] },
  { id: 15, title: "개선 후 재점검", brief: "동일한 점검 기준으로 조치 결과를 다시 확인해 해결 여부와 부작용을 확인한다.", cmd: "retest --finding WEB-001", root: "retest", rule: "retest", success: ["[RETEST] WEB-001", "CSP header: present in clean training fixture", "Regression checks: pass (sample)", "Status: remediated in simulation", "[+] 동일 기준의 재점검을 완료했습니다."] },
  { id: 16, title: "최종 모의해킹 보고서", brief: "범위·방법·제약·증거·위험도·개선 권고·재점검 결과를 정리해 보고서를 완성한다.", cmd: "report --format markdown", root: "report", rule: "assessment-report", success: ["[PENETRATION TEST REPORT] TRAINING ENGAGEMENT", "Scope and authorization: documented", "Methods: inventory · service review · web/TLS/access review · static evidence validation", "Findings: WEB-001 MEDIUM · AUTH-001 MEDIUM · SVC-001 HIGH candidate", "Remediation and retest: WEB-001 PASS (simulation)", "Limitations: no live traffic, exploitation, credentials, or real systems", "[+] 화이트햇 모의해킹 보고서 작성 완료"] }
];

const MISSIONS_BLACK = [
  { id: 1, title: "정찰 단계: 시스템 구조 파악", brief: "공격자 관점에서 자산·서비스·기술 정보가 어떤 공격 표면을 드러내는지 가상 환경에서 학습한다.", cmd: "intrusion-model --phase recon", root: "intrusion-model", rule: "intrusion-phase-recon", success: ["[ATTACKER VIEW] RECONNAISSANCE MODEL", "외부에 보이는 호스트·서비스·기술 정보가 공격 표면을 구성합니다.", "DEFENDER TELEMETRY: DNS·방화벽·웹 접근 로그", "[SIMULATION] 실제 스캔이나 네트워크 요청은 발생하지 않았습니다."] },
  { id: 2, title: "초기 침해 단계 이해", brief: "취약한 설정이나 인증 정책이 침해로 이어지는 과정을 사건 기록으로 분석한다. 실제 로그인 시도나 익스플로잇은 수행하지 않는다.", cmd: "intrusion-model --phase initial-access", root: "intrusion-model", rule: "intrusion-phase-initial", success: ["[ATTACKER VIEW] INITIAL ACCESS MODEL", "Scenario: weak authentication policy / exposed admin surface", "DEFENDER TELEMETRY: failed sign-ins · MFA challenges · WAF alerts", "[SIMULATION] 계정 접근이나 취약점 악용은 실행되지 않았습니다."] },
  { id: 3, title: "권한 경계와 시스템 장악 개념", brief: "과도한 권한이나 잘못된 역할 분리가 시스템 전체에 어떤 영향을 주는지 가상 이벤트로 학습한다.", cmd: "intrusion-model --phase privilege-change", root: "intrusion-model", rule: "intrusion-phase-privilege", success: ["[ATTACKER VIEW] PRIVILEGE BOUNDARY MODEL", "Scenario: a test service has a broader role than its business purpose requires", "DEFENDER TELEMETRY: privileged command audit · role-change event · access review", "[SIMULATION] 권한 상승 명령이나 실제 계정 변경은 수행되지 않았습니다."] },
  { id: 4, title: "지속성 단계와 백도어 흔적", brief: "시스템에 비인가 구성 요소가 남아 있다고 가정하고 서비스 메타데이터·무결성 변경 흔적을 관찰한다.", cmd: "intrusion-model --phase persistence", root: "intrusion-model", rule: "intrusion-phase-persistence", success: ["[ATTACKER VIEW] PERSISTENCE INDICATOR MODEL", "Scenario: unapproved service metadata appears in the asset inventory", "DEFENDER TELEMETRY: service inventory drift · file integrity alert · startup inventory diff", "실제 백도어·예약 작업·자동 실행 항목은 생성되지 않았습니다."] },
  { id: 5, title: "명령 통신·외부 연결 흔적", brief: "주기적으로 반복되는 외부 통신 이벤트가 어떻게 탐지 지표가 되는지 관찰한다.", cmd: "intrusion-model --phase command-channel", root: "intrusion-model", rule: "intrusion-phase-channel", success: ["[ATTACKER VIEW] COMMAND CHANNEL INDICATOR MODEL", "Scenario: periodic outbound event interval appears in a sample flow log", "DEFENDER TELEMETRY: DNS·proxy·firewall flow correlation", "실제 통신 채널이나 원격 명령 기능은 만들어지지 않았습니다."] },
  { id: 6, title: "시스템 영향과 데이터 위험", brief: "시스템 침해가 기밀성·무결성·가용성에 미치는 영향을 이해하고 사고 범위를 평가한다.", cmd: "intrusion-model --phase impact", root: "intrusion-model", rule: "intrusion-phase-impact", success: ["[ATTACKER VIEW] IMPACT MODEL", "Confidentiality: sample record exposure risk", "Integrity: sample configuration mismatch", "Availability: one test service disruption scenario", "실제 데이터 읽기·복사·변경·서비스 중단은 발생하지 않았습니다."] },
  { id: 7, title: "권한·지속성 이벤트 분석", brief: "가상 로그에서 권한 변경과 비인가 서비스 등록 흔적을 찾아 시간 순서로 정리한다.", cmd: "privilege-indicators --summary", root: "privilege-indicators", rule: "privilege-indicators", success: ["[INDICATORS] privileged role change outside approved window", "[INDICATORS] unexpected service metadata: legacy-sync.service", "[INDICATORS] integrity baseline mismatch", "[+] 각 항목은 단독 확정 증거가 아니며 다른 로그와 교차 확인해야 합니다."] },
  { id: 8, title: "시스템 구조와 영향 범위 분석", brief: "가상 호스트의 서비스·계정·데이터 경계를 확인하고 영향 범위를 추정한다.", cmd: "system-map --detail", root: "system-map", rule: "system-map", success: ["[SYSTEM MAP] SYNTHETIC ENVIRONMENT", "Edge: nginx · Application: training-app · Identity: test-accounts", "Data: synthetic-records · Admin boundary: sample-role-admin", "[+] 구성 요소와 신뢰 경계를 파악했습니다."] },
  { id: 9, title: "침해 이벤트 상관 분석", brief: "인증 이상·권한 변화·지속성·주기적 통신 흔적을 시간순으로 연결한다.", cmd: "log-correlate --window 1h", root: "log-correlate", rule: "log-correlate", success: ["[CORRELATION] authentication anomaly → role-change indicator → service metadata → periodic outbound event", "Confidence: illustrative only", "[+] 단일 로그에 의존하지 않고 독립된 증거를 상호 검증했습니다."] },
  { id: 10, title: "시스템 침해 시나리오 보고서", brief: "공격 단계와 방어 측 탐지 신호, 영향을 종합해 보안 분석 보고서를 작성한다.", cmd: "report --format markdown", root: "report", rule: "threat-report", success: ["[SYSTEM COMPROMISE ANALYSIS REPORT] SIMULATION", "Phases: reconnaissance · initial-access concept · privilege boundary · persistence indicators · command-channel indicators · impact", "Evidence: synthetic logs and fixed configuration records", "Defender actions: preserve evidence · isolate affected scope · validate identities · restore known-good baseline", "[+] 시스템 침해 흐름 분석 보고서 작성 완료"] }
];

/* ===================== STATE ===================== */
const state = {
  screen: "home", path: null, mission: 0,
  myHP: 100, aiHP: 100,
  history: [], historyCursor: 0, historyDraft: "", completion: null,
  missionComplete: false,
  cwd: "/home/analyst",
  incident: {
    staged: false, detected: false, evidenceCollected: false, hostIsolated: false,
    serviceQuarantined: false, credentialsRotated: false, integrityChecked: false, recovered: false
  },
  assessment: {
    scopeApproved: false, assetsReviewed: false, networkReviewed: false, nmapReviewed: false, servicesReviewed: false,
    webReviewed: false, tlsReviewed: false, accessReviewed: false, inputReviewed: false, apiReviewed: false,
    vulnerabilityReviewed: false, evidenceCollected: false, findingCreated: false,
    remediationPlanned: false, retestPassed: false, reportGenerated: false
  },
  intrusion: { recon: false, initial: false, privilege: false, persistence: false, channel: false, impact: false, indicatorsReviewed: false, mapReviewed: false, logsCorrelated: false, reportGenerated: false }
};
const app = document.getElementById("app");

/* ===================== RENDER / NAVIGATION ===================== */
function render() {
  const screens = { home: renderHome, pathSelect: renderPathSelect, hub: renderHub, mission: renderMission, duelSetup: renderDuelSetup, duel: renderDuel };
  (screens[state.screen] || renderHome)();
}
function go(screen) { state.screen = screen; render(); window.scrollTo({ top: 0, behavior: "auto" }); }
function renderHome() {
  app.innerHTML = `
    <h1>🖥 HACKHUB LAB v11</h1>
    <div class="sub">화이트햇 모의해킹 실무 흐름 · 공격자 관점 시스템 침해 단계 학습</div>
    <section class="panel">
      <p class="intro-copy">화이트햇은 승인·범위 확인부터 자산 조사, 취약점 검토, 개선·재점검·보고까지 진행합니다. 공격자 관점은 시스템 침해 단계와 탐지 흔적을 가상 시나리오로 학습합니다.</p>
      <button class="btn big" onclick="go('pathSelect')">▶ 체험 시작하기</button>
    </section>
    <div class="notice">⚠ 명령어는 브라우저 안의 가상 데이터만 표시합니다. 실제 네트워크 스캔, 공격, 로그인 시도, 파일 접근 또는 시스템 명령 실행은 하지 않습니다. 반드시 권한이 있는 실습 환경에서만 보안 도구를 학습하세요.</div>`;
}
function renderPathSelect() {
  app.innerHTML = `
    <h1>경로 선택</h1><div class="sub">어떤 관점으로 체험하시겠습니까?</div>
    <div class="grid2">
      <article class="card white" role="button" tabindex="0" onclick="selectPath('white')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();selectPath('white')}">
        <h2>🛡 화이트햇 · 모의해킹 실무</h2><p>승인과 범위를 확인하고, 자산·서비스·웹·인증·취약점 후보를 점검한 뒤 증거·개선·재점검·보고서를 작성한다.</p>
        <span class="tag">사전 승인</span><span class="tag">자산 조사</span><span class="tag">취약점 검토</span><span class="tag">개선·재점검</span>
      </article>
      <article class="card black" role="button" tabindex="0" onclick="selectPath('black')" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();selectPath('black')}">
        <h2>☠ 블랙햇 관점 · 시스템 장악 시나리오</h2><p>정찰, 초기 침해 개념, 권한 경계, 지속성 징후, 외부 통신 신호, 시스템 영향을 합성 사고 기록으로 학습한다.</p>
        <span class="tag">정찰</span><span class="tag">초기 침해 개념</span><span class="tag">권한 변화</span><span class="tag">침해 영향</span>
      </article>
    </div><div class="page-back"><span class="back" onclick="go('home')">← 처음으로</span></div>`;
}
function selectPath(path) {
  state.path = path;
  state.mission = 0;
  resetIncident();
  resetAssessment();
  state.cwd = path === "white" ? "/home/analyst" : "/home/learner";
  if (path === "white") state.incident.staged = true;
  resetTerminalState();
  go("hub");
}
function resetIncident() {
  state.incident = { staged: false, detected: false, evidenceCollected: false, hostIsolated: false, serviceQuarantined: false, credentialsRotated: false, integrityChecked: false, recovered: false };
}
function resetAssessment() {
  state.assessment = { scopeApproved: false, assetsReviewed: false, networkReviewed: false, nmapReviewed: false, servicesReviewed: false, webReviewed: false, tlsReviewed: false, accessReviewed: false, inputReviewed: false, apiReviewed: false, vulnerabilityReviewed: false, evidenceCollected: false, findingCreated: false, remediationPlanned: false, retestPassed: false, reportGenerated: false };
  state.intrusion = { recon: false, initial: false, privilege: false, persistence: false, channel: false, impact: false, indicatorsReviewed: false, mapReviewed: false, logsCorrelated: false, reportGenerated: false };
}
function assessmentStatusLines() {
  const a = state.assessment;
  const mark = value => value ? "[DONE]" : "[TODO]";
  return [
    `scope / authorization  ${mark(a.scopeApproved)}`,
    `asset inventory        ${mark(a.assetsReviewed)}`,
    `analyst network        ${mark(a.networkReviewed)}`,
    `target service review  ${mark(a.nmapReviewed && a.servicesReviewed)}`,
    `web configuration      ${mark(a.webReviewed)}`,
    `TLS / certificates     ${mark(a.tlsReviewed)}`,
    `identity / access      ${mark(a.accessReviewed)}`,
    `input validation       ${mark(a.inputReviewed)}`,
    `API / business logic   ${mark(a.apiReviewed)}`,
    `vulnerability triage   ${mark(a.vulnerabilityReviewed)}`,
    `evidence collection    ${mark(a.evidenceCollected)}`,
    `finding registration   ${mark(a.findingCreated)}`,
    `remediation plan       ${mark(a.remediationPlanned)}`,
    `retest                 ${mark(a.retestPassed)}`,
    `final report           ${mark(a.reportGenerated)}`
  ];
}
function intrusionStatusLines() {
  const x = state.intrusion;
  const mark = value => value ? "[DONE]" : "[TODO]";
  return [
    `reconnaissance         ${mark(x.recon)}`,
    `initial-access concept ${mark(x.initial)}`,
    `privilege boundary     ${mark(x.privilege)}`,
    `persistence indicators ${mark(x.persistence)}`,
    `command-channel signal ${mark(x.channel)}`,
    `system impact          ${mark(x.impact)}`
  ];
}

function renderHub() {
  const white = state.path === "white";
  const commands = white ? COMMANDS_WHITE : COMMANDS_BLACK;
  const missions = white ? MISSIONS_WHITE : MISSIONS_BLACK;
  const grouped = commands.reduce((acc, item) => { (acc[item.category] ||= []).push(item); return acc; }, {});
  app.innerHTML = `
    <h1 class="${white ? "title-white" : "title-red"}">${white ? "🛡 화이트햇 모의해킹" : "☠ 블랙햇 시스템 장악 시나리오"} 허브</h1>
    <div class="sub">${missions.length}개 실무 단계 · ${commands.length}개 명령어 · 개별 옵션과 조합 지원</div>
    <section class="panel"><b class="section-label">📋 미션 목록</b><div class="mission-list">
      ${missions.map((mission, index) => `<div class="mission-row"><div><b>${mission.id}. ${escapeHTML(mission.title)}</b><div class="mission-description">${escapeHTML(mission.brief)}</div><div class="command-example">예시: <code>${escapeHTML(mission.cmd)}</code></div></div><button class="btn ${white ? "" : "red"}" onclick="startMission(${index})">실행</button></div>`).join("")}
    </div></section>
    <section class="panel"><b class="section-label">⌨ 터미널 명령어 사전 (${commands.length})</b>
      ${Object.entries(grouped).map(([category, items]) => `<div class="command-category"><div class="category-title">${escapeHTML(category)}</div>${items.map(item => `<div class="command-row"><div><b>${escapeHTML(item.name)}</b><div class="mission-description">${escapeHTML(item.desc)}</div><code>${escapeHTML(item.example)}</code><div class="option-count">옵션 ${(OPTION_CATALOG[item.name] || []).length}개 · help ${escapeHTML(item.name)}로 옵션 확인</div></div><button class="btn download-btn ${white ? "" : "red"}" onclick="showCommandInfo('${escapeJSString(item.name)}')">설명</button></div>`).join("")}</div>`).join("")}
      <div class="hint">명령어는 전부 시뮬레이션입니다. 설치하거나 실제 프로그램을 실행하지 않습니다.</div>
    </section>
    <section class="panel duel-panel"><b class="section-label">⌨ 자유 실습 터미널</b><p class="panel-copy">${white ? "미션을 벗어나도 승인된 가상 대상의 점검 명령과 보고서 작성 과정을 연습할 수 있습니다." : "미션을 벗어나도 시스템 침해 단계의 가상 로그와 구성 정보를 자유롭게 분석할 수 있습니다."}</p><button class="btn ${white ? "" : "red"}" onclick="go('duelSetup')">터미널 열기</button></section>
    <div><span class="back" onclick="go('pathSelect')">← 경로 다시 선택</span></div>`;
}
function showCommandInfo(name) {
  const list = state.path === "white" ? COMMANDS_WHITE : COMMANDS_BLACK;
  const item = list.find(x => x.name === name);
  if (!item) return;
  const options = OPTION_CATALOG[item.name] || [];
  const optionText = options.length ? options.map(opt => `${opt.flags.join(" / ")}${opt.value ? ` <${opt.value}>` : ""} — ${opt.description}`).join("\n") : "등록된 개별 옵션이 없습니다.";
  alert(`${item.name}\n분류: ${item.category}\n설명: ${item.desc}\n사용 예시: ${item.usage}\n\n[옵션 ${options.length}개]\n${optionText}\n\n※ 학습용 시뮬레이션이며 실제 시스템 명령은 실행되지 않습니다.`);
}

function nmapQuickGuideMarkup() {
  const items = [
    ["-sS", "TCP SYN 유형"], ["-sT", "TCP 연결 유형"], ["-sU", "UDP 유형"],
    ["-sV", "서비스·버전 정보"], ["-O", "운영체제 추정"], ["-A", "OS·버전 등 종합 정보"],
    ["-p 80", "80번 포트만 선택"], ["-p 22,80,443", "지정 포트 선택"], ["-p-", "전체 포트 범위 선택"],
    ["-F", "빠른 포트 집합"], ["-sn", "포트 스캔 없이 호스트 상태"], ["-Pn", "호스트 검색 생략"],
    ["-n", "이름 해석 생략"], ["-v / -vv", "상세 출력"], ["-T4", "타이밍 템플릿 선택"]
  ];
  return `<section class="panel nmap-guide"><div class="guide-heading"><b>⌨ Nmap 옵션 빠른 안내</b><button class="btn" type="button" onclick="printCommandHelp('nmap')">전체 옵션 도움말을 터미널에 출력</button></div><div class="nmap-option-grid">${items.map(([flag, desc]) => `<div class="nmap-option"><code>${escapeHTML(flag)}</code><span>${escapeHTML(desc)}</span></div>`).join("")}</div><div class="hint">정확한 전체 목록: <code>help nmap</code> 또는 <code>nmap --help</code> · 실제 옵션의 의미와 이 시뮬레이터 출력 범위는 도움말을 확인하세요.</div></section>`;
}
function printCommandHelp(command) {
  const term = document.getElementById("term");
  if (!term) return;
  printLine(term, `${state.path === "white" ? "analyst" : "learner"}@hackhub:${state.cwd}$ help ${command}`, "l-user");
  formatCommandHelp(command).forEach(line => printLine(term, line, "l-out"));
  term.scrollTop = term.scrollHeight;
  const input = document.getElementById("cmdInput");
  if (input) input.focus();
}

/* ===================== MISSION TERMINAL ===================== */
function startMission(index) { state.mission = index; resetTerminalState(); state.missionComplete = false; go("mission"); }
function renderMission() {
  const white = state.path === "white";
  const mission = (white ? MISSIONS_WHITE : MISSIONS_BLACK)[state.mission];
  const prompt = white ? `analyst@hackhub:${state.cwd}$` : `learner@hackhub:${state.cwd}$`;
  app.innerHTML = `
    <h1 class="${white ? "title-white" : "title-red"}">미션 ${mission.id}: ${escapeHTML(mission.title)}</h1>
    <div class="mission-box ${white ? "" : "black"}">${escapeHTML(mission.brief)}<div class="hint">목표 명령어: <code>${escapeHTML(mission.cmd)}</code></div></div>
    ${terminalMarkup(prompt, "명령어 입력 후 Enter")}
    <div id="missionActions" class="terminal-actions" aria-live="polite"></div>
    ${mission.root === "nmap" ? nmapQuickGuideMarkup() : ""}
    ${white ? `<section class="panel incident-panel workflow-panel"><b class="section-label">모의해킹 진행 상태</b><div id="assessmentStatus" class="incident-status"></div></section>` : `<section class="panel incident-panel workflow-panel"><b class="section-label">시스템 침해 단계</b><div id="intrusionStatus" class="incident-status"></div></section>`}
    <div class="page-back"><span class="back" onclick="go('hub')">← 허브로 돌아가기</span></div>`;
  const term = document.getElementById("term");
  printLine(term, `# ${mission.title} — 가상 대상: ${LAB_HOST}`, "l-sys");
  printLine(term, white ? "화이트햇 절차: scope-check → 자산·서비스·웹 점검 → 증거·개선·재점검 → report" : "블랙햇 관점: intrusion-model --phase recon부터 시스템 침해의 각 단계를 가상 모델로 학습", "l-sys");
  printLine(term, "type 'help' for commands · 'help nmap' for options · 결과는 모두 SIMULATION", "l-sys");
  updateIncidentPanel();
  updateWorkflowPanel();
  attachTerminalControls({ prompt, getSuggestions: current => getSuggestions(white, current), onSubmit: submitMissionCmd });
}
function submitMissionCmd(raw) {
  if (!raw) return;
  rememberCommand(raw);
  const term = document.getElementById("term");
  const white = state.path === "white";
  const mission = (white ? MISSIONS_WHITE : MISSIONS_BLACK)[state.mission];
  const prompt = white ? `analyst@hackhub:${state.cwd}$` : `learner@hackhub:${state.cwd}$`;
  printLine(term, `${prompt} ${raw}`, "l-user");
  const result = runSimulatedCommand(raw, white);
  result.lines.forEach(line => printLine(term, line, result.error ? "l-err" : "l-out"));
  updateIncidentPanel();
  updateWorkflowPanel();

  if (!result.error && !state.missionComplete && missionSatisfied(raw, mission)) {
    state.missionComplete = true;
    printLine(term, "", "l-sys");
    printLine(term, "✅ 목표 확인! 미션 결과 요약", "l-sys");
    mission.success.forEach(line => printLine(term, line, "l-out"));
    const actions = document.getElementById("missionActions");
    if (actions) {
      actions.innerHTML = "";
      const button = document.createElement("button");
      button.className = `btn ${white ? "" : "red"}`;
      button.textContent = state.mission < (white ? MISSIONS_WHITE : MISSIONS_BLACK).length - 1 ? "계속 →" : "허브로 →";
      button.style.marginTop = "8px";
      button.addEventListener("click", () => {
        const set = white ? MISSIONS_WHITE : MISSIONS_BLACK;
        if (state.mission < set.length - 1) startMission(state.mission + 1);
        else { alert("🏆 모든 미션을 완료했습니다!"); go("hub"); }
      });
      actions.appendChild(button);
    }
  } else if (!result.error && !state.missionComplete) {
    printLine(term, `미션 목표 명령: ${mission.cmd}`, "l-sys");
    printLine(term, "다른 명령도 확인할 수 있습니다. 목표 명령의 옵션까지 입력하면 미션이 완료됩니다.", "l-sys");
  }
  term.scrollTop = term.scrollHeight;
}
function missionSatisfied(raw, mission) {
  const tokens = tokenize(raw);
  const command = (tokens[0] || "").toLowerCase();
  if (command !== mission.root) return false;
  const parsed = parseCommandOptions(command, tokens.slice(1));
  if (parsed.errors.length) return false;
  const flags = new Set(parsed.options.map(item => item.flag));
  const args = parsed.positionals;
  const a = state.assessment;
  const hasValue = key => parsed.values[key] !== undefined && parsed.values[key] !== true && String(parsed.values[key]).length > 0;
  switch (mission.rule) {
    case "scope-check": return a.scopeApproved;
    case "asset-inventory": return a.scopeApproved && a.assetsReviewed;
    case "ip-address": return a.scopeApproved && a.assetsReviewed && a.networkReviewed;
    case "nmap-service": {
      const hasTarget = args.some(value => [LAB_HOST, "local", "localhost"].includes(value));
      const serviceDetection = flags.has("-sV") || flags.has("-A");
      const portValue = parsed.values["-p"];
      const hasRequiredPorts = flags.has("-p-") || (typeof portValue === "string" && [22, 80, 443].every(required => portValue.split(",").some(part => {
        const trimmed = part.trim();
        if (/^\d+-\d+$/.test(trimmed)) { const [from, to] = trimmed.split("-").map(Number); return required >= from && required <= to; }
        return Number(trimmed) === required;
      })));
      const portLimitedByOpen = flags.has("--open") ? true : true;
      return hasTarget && serviceDetection && hasRequiredPorts && portLimitedByOpen && a.scopeApproved && a.assetsReviewed && a.networkReviewed && a.nmapReviewed;
    }
    case "service-review": return a.scopeApproved && a.assetsReviewed && a.networkReviewed && a.nmapReviewed && a.servicesReviewed;
    case "web-audit": return a.servicesReviewed && a.webReviewed;
    case "tls-audit": return a.webReviewed && a.tlsReviewed;
    case "access-review": return a.webReviewed && a.tlsReviewed && a.accessReviewed;
    case "input-review": return a.accessReviewed && a.inputReviewed;
    case "api-review": return a.accessReviewed && a.inputReviewed && a.apiReviewed;
    case "vuln-review": return a.servicesReviewed && a.webReviewed && a.tlsReviewed && a.accessReviewed && a.inputReviewed && a.apiReviewed && a.vulnerabilityReviewed;
    case "evidence-collect": return a.vulnerabilityReviewed && a.evidenceCollected && hasValue("--finding");
    case "finding-add": return a.evidenceCollected && a.findingCreated && hasValue("--id") && hasValue("--severity");
    case "remediation-plan": return a.findingCreated && a.remediationPlanned;
    case "retest": return a.remediationPlanned && a.retestPassed;
    case "assessment-report": return a.reportGenerated;
    case "intrusion-phase-recon": return state.intrusion.recon;
    case "intrusion-phase-initial": return state.intrusion.initial;
    case "intrusion-phase-privilege": return state.intrusion.privilege;
    case "intrusion-phase-persistence": return state.intrusion.persistence;
    case "intrusion-phase-channel": return state.intrusion.channel;
    case "intrusion-phase-impact": return state.intrusion.impact;
    case "privilege-indicators": return state.intrusion.indicatorsReviewed;
    case "system-map": return state.intrusion.mapReviewed;
    case "log-correlate": return state.intrusion.logsCorrelated;
    case "threat-report": return state.intrusion.reportGenerated;
    default: return false;
  }
}

/* ===================== COMMAND OPTION CATALOG ===================== */
// 옵션은 각 명령의 실제 문법을 참고해 등록합니다. 모든 실행 결과는 가상 데이터입니다.
const OPT = (flags, description, value = null, values = [], optionalValue = false, optionalDefault = true) => ({
  flags: Array.isArray(flags) ? flags : [flags], description, value, values, optionalValue, optionalDefault
});

const OPTION_CATALOG = {
  nmap: [
    OPT("-sL", "대상 목록만 표시하는 목록 스캔"),
    OPT("-sn", "호스트 검색만 수행하고 포트 목록은 표시하지 않음"),
    OPT("-Pn", "호스트 검색 단계를 생략하는 옵션"),
    OPT("-sS", "TCP SYN 스캔 방식 선택(가상 실행)"),
    OPT("-sT", "TCP 연결 스캔 방식 선택(가상 실행)"),
    OPT("-sU", "UDP 포트 점검 방식 선택(가상 실행)"),
    OPT("-sA", "TCP ACK 방식 결과 유형 표시(가상 실행)"),
    OPT("-sW", "TCP Window 방식 결과 유형 표시(가상 실행)"),
    OPT("-sM", "TCP Maimon 방식 결과 유형 표시(가상 실행)"),
    OPT("-sN", "TCP Null 방식 결과 유형 표시(가상 실행)"),
    OPT("-sF", "TCP FIN 방식 결과 유형 표시(가상 실행)"),
    OPT("-sX", "TCP Xmas 방식 결과 유형 표시(가상 실행)"),
    OPT("-sO", "IP 프로토콜 식별 결과 유형 표시(가상 실행)"),
    OPT("-sV", "서비스 및 버전 정보 탐지 결과 표시"),
    OPT("-sC", "기본 스크립트 결과 유형 표시(실행 불가, 합성 설명만)"),
    OPT("-O", "운영체제 식별 결과 표시(가상 데이터)"),
    OPT("-A", "OS·서비스·경로 정보의 종합 결과 표시(가상 데이터)"),
    OPT("-p", "확인할 포트 또는 포트 범위", "PORTS", ["22,80,443", "80", "1-1024"]),
    OPT("-p-", "TCP 전체 포트 범위(1~65535) 선택"),
    OPT("-F", "간단한 기본 포트 집합 선택"),
    OPT("-r", "포트를 순차 순서로 표시"),
    OPT("-n", "이름 해석 없이 숫자 주소 표시"),
    OPT("-R", "역방향 이름 정보 표시(가상 데이터)"),
    OPT("-4", "IPv4 전용 대상 주소 사용"),
    OPT("-6", "IPv6 전용 대상 주소 사용"),
    OPT("-v", "상세 출력 수준 증가"),
    OPT("-vv", "상세 출력 수준을 더 증가"),
    OPT("-d", "진단용 상세 메시지 표시"),
    OPT("-T", "타이밍 템플릿 선택", "0-5", ["0", "1", "2", "3", "4", "5"]),
    OPT("--top-ports", "상위 빈도 포트 개수 선택", "COUNT", ["10", "100", "1000"]),
    OPT("--exclude-ports", "결과에서 제외할 포트 범위 지정", "PORTS", ["25,110", "3306", "1-100"]),
    OPT("--version-intensity", "서비스 버전 확인 강도(0~9)", "LEVEL", ["0", "2", "5", "7", "9"]),
    OPT("--version-trace", "버전 확인 과정에 대한 샘플 설명 표시"),
    OPT("--osscan-limit", "운영체제 식별 결과의 적용 조건 설명"),
    OPT(["--osscan-guess", "--fuzzy"], "운영체제 추정 후보와 신뢰도 표시"),
    OPT("--max-os-tries", "운영체제 식별 재시도 상한(가상 표시)", "COUNT", ["1", "2", "5"]),
    OPT("--allports", "서비스 버전 탐지 제외 포트 규칙을 해제한 것으로 표시"),
    OPT("--min-rate", "가상 결과의 최소 처리율 표시용 수치", "RATE", ["10", "100"]),
    OPT("--max-rate", "가상 결과의 최대 처리율 표시용 수치", "RATE", ["100", "500"]),
    OPT("--max-retries", "가상 재시도 횟수", "COUNT", ["1", "3", "5"]),
    OPT("--host-timeout", "가상 호스트 제한 시간", "TIME", ["30s", "1m", "5m"]),
    OPT("--scan-delay", "가상 요청 간격 설명값", "TIME", ["100ms", "1s"]),
    OPT("--max-scan-delay", "가상 요청 간격 최대값", "TIME", ["1s", "5s"]),
    OPT("--open", "열린 상태로 분류된 항목만 표시"),
    OPT("--reason", "상태 판정 이유 표시"),
    OPT("--packet-trace", "전송 없이 미리 구성한 패킷 설명 예시 표시"),
    OPT("--stats-every", "가상 통계 요약 간격", "TIME", ["5s", "10s", "30s"]),
    OPT("--resolve-all", "가상 이름 해석 결과를 모두 표시"),
    OPT("--traceroute", "가상 경로 정보 표시"),
    OPT("--version-light", "서비스 버전 탐지 강도를 낮게 설정(-sV 필요)"),
    OPT("--version-all", "서비스 버전 탐지 강도를 높게 설정(-sV 필요)"),
    OPT("-h", "도움말과 주요 옵션 표시"),
    OPT("-V", "Nmap 버전 표시")
  ],
  ip: [
    OPT(["-V", "-Version"], "iproute2 호환 엔진 버전 표시"),
    OPT(["-a", "-all"], "지원되는 show 객체의 전체 엔트리 표시"),
    OPT(["-h", "-human", "-human-readable"], "통계 바이트를 사람이 읽기 쉬운 단위로 표시"),
    OPT(["-s", "-stats", "-statistics"], "인터페이스 통계 표시"),
    OPT(["-d", "-details"], "링크 상세 정보 표시"),
    OPT(["-r", "-resolve"], "출력의 주소를 훈련용 호스트 이름으로 해석(외부 DNS 조회 없음)"),
    OPT("-iec", "통계에 IEC 단위(KiB/MiB) 사용"),
    OPT(["-f", "-family"], "주소 계열 선택", "FAMILY", ["inet", "inet6", "link"]),
    OPT("-4", "IPv4 계열 선택"), OPT("-6", "IPv6 계열 선택"),
    OPT("-0", "링크 계열 주소 표시"),
    OPT(["-o", "-oneline"], "각 항목을 한 줄로 출력"),
    OPT(["-n", "-netns"], "가상 네트워크 네임스페이스 선택", "NAME", ["default", "lab"]),
    OPT(["-c", "--color"], "터미널 색상 출력(always/auto/never)", "WHEN", ["always", "auto", "never"], true, "always"),
    OPT(["-br", "-brief"], "주소·링크·이웃 정보를 간단한 표로 표시"),
    OPT(["-j", "-json"], "JSON 형식으로 출력"),
    OPT(["-p", "-pretty"], "JSON 출력에 들여쓰기 적용(-j와 함께 사용)")
  ],
  ss: [
    OPT("-a", "대기·연결 소켓을 포함한 전체 표시"), OPT("-l", "대기 중인 소켓만 표시"),
    OPT("-t", "TCP 소켓 표시"), OPT("-u", "UDP 소켓 표시"), OPT("-x", "UNIX 도메인 소켓 표시"),
    OPT("-w", "RAW 소켓 표시"), OPT("-n", "서비스 이름 대신 숫자 표시"), OPT("-p", "소켓과 연결된 프로세스 정보 표시(샘플)"),
    OPT("-e", "확장 소켓 정보 표시"), OPT("-m", "소켓 메모리 사용 정보 표시"), OPT("-o", "타이머 정보 표시"),
    OPT("-i", "TCP 내부 정보 표시"), OPT("-s", "요약 통계 표시"), OPT("-4", "IPv4 소켓만 표시"),
    OPT("-6", "IPv6 소켓만 표시"), OPT("-r", "주소를 이름으로 해석(가상 데이터)"), OPT("-H", "헤더 행 생략"), OPT("-O", "각 소켓을 한 줄로 표시")
  ],
  netstat: [
    OPT("-a", "모든 연결 및 대기 포트 표시"), OPT("-l", "대기 중인 서버 소켓 표시"), OPT("-t", "TCP 연결 표시"),
    OPT("-u", "UDP 연결 표시"), OPT("-n", "주소와 포트를 숫자로 표시"), OPT("-p", "프로세스 정보 표시(샘플)"),
    OPT("-r", "라우팅 테이블 표시"), OPT("-s", "프로토콜별 통계 표시"), OPT("-i", "네트워크 인터페이스 통계 표시"),
    OPT("-g", "멀티캐스트 그룹 정보 표시"), OPT("-c", "반복 갱신 모드(시뮬레이터에서는 1회만 표시)"), OPT("-e", "확장 정보 표시"),
    OPT("-W", "주소를 자르지 않고 표시"), OPT("-4", "IPv4만 표시"), OPT("-6", "IPv6만 표시")
  ],
  ping: [
    OPT("-4", "IPv4 사용"), OPT("-6", "IPv6 사용"), OPT("-c", "전송할 요청 횟수", "COUNT", ["1", "4", "5"]),
    OPT("-i", "요청 간격(초)", "SECONDS", ["0.5", "1", "2"]), OPT("-s", "데이터 크기(바이트)", "BYTES", ["32", "56", "64"]),
    OPT("-W", "응답 대기 시간(초)", "SECONDS", ["1", "2", "5"]), OPT("-w", "전체 제한 시간(초)", "SECONDS", ["5", "10"]),
    OPT("-n", "이름 해석 없이 숫자 주소 표시"), OPT("-q", "요약만 표시"), OPT("-v", "상세 출력"), OPT("-D", "타임스탬프 표시"),
    OPT("-O", "누락된 응답을 표시")
  ],
  traceroute: [
    OPT("-4", "IPv4 사용"), OPT("-6", "IPv6 사용"), OPT("-n", "주소 이름 해석 생략"),
    OPT("-m", "최대 홉 수", "HOPS", ["5", "10", "20", "30"]), OPT("-q", "홉마다 보낼 질의 수", "COUNT", ["1", "3", "5"]),
    OPT("-w", "응답 대기 시간", "SECONDS", ["1", "2", "3"]), OPT("-I", "ICMP 방식 표시"), OPT("-T", "TCP 방식 표시"),
    OPT("-U", "UDP 방식 표시"), OPT("-p", "시작 포트 번호", "PORT", ["33434", "443", "53"])
  ],
  dig: [
    OPT("-4", "IPv4 전송 방식 선택"), OPT("-6", "IPv6 전송 방식 선택"), OPT("-x", "역방향 조회 형식"),
    OPT("-t", "레코드 종류 지정", "TYPE", ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]),
    OPT("-p", "DNS 서버 포트 지정", "PORT", ["53", "5353"]), OPT("-q", "조회 이름 지정", "NAME", [LAB_HOST]),
    OPT("+short", "간단한 답변만 표시"), OPT("+noall", "기본 섹션 표시 비활성화"), OPT("+answer", "답변 섹션 표시"),
    OPT("+trace", "위임 경로 예시 표시(가상 데이터)"), OPT("+dnssec", "DNSSEC 관련 정보 표시(샘플)"), OPT("+tcp", "TCP 질의 방식 표시(가상 데이터)")
  ],
  curl: [
    OPT(["-I", "--head"], "HEAD 전송으로 응답 헤더만 표시"), OPT(["-i", "--include"], "응답 헤더를 본문 앞에 표시"),
    OPT(["-L", "--location"], "리디렉션 결과를 따라간 가상 응답 표시"), OPT(["-s", "--silent"], "진행 메시지 생략"),
    OPT(["-S", "--show-error"], "오류 메시지 표시"), OPT(["-v", "--verbose"], "요청·응답 설명을 상세 표시"), OPT(["-h", "--help"], "도움말 표시"),
    OPT(["-A", "--user-agent"], "User-Agent 문자열 지정", "STRING", ["HACKHUB-LAB", "Mozilla/5.0 (training)"]),
    OPT(["-H", "--header"], "요청 헤더 예시 지정", "HEADER", ["Accept: application/json", "Cache-Control: no-cache"]),
    OPT(["-X", "--request"], "요청 메서드 지정(가상 GET/HEAD만 지원)", "METHOD", ["GET", "HEAD"]),
    OPT(["--max-time"], "전체 제한 시간(초)", "SECONDS", ["5", "10", "30"]),
    OPT(["--connect-timeout"], "연결 제한 시간(초)", "SECONDS", ["2", "5", "10"]),
    OPT(["--max-redirs"], "리디렉션 최대 횟수", "COUNT", ["3", "5", "10"]),
    OPT("-G", "데이터가 아닌 URL 쿼리 형식으로 표시")
  ],
  journalctl: [
    OPT(["-b", "--boot"], "현재 부팅 기록만 표시"),
    OPT(["-n", "--lines"], "마지막 로그 줄 수", "COUNT", ["10", "20", "50", "100"]),
    OPT(["-p", "--priority"], "우선순위 필터", "PRIORITY", ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]),
    OPT(["-u", "--unit"], "서비스 단위 필터", "UNIT", ["sshd", "nginx", "systemd"]), OPT(["-k", "--dmesg"], "커널 메시지만 표시"),
    OPT(["-r", "--reverse"], "최신 로그부터 표시"), OPT(["-o", "--output"], "출력 형식 지정", "FORMAT", ["short", "json", "cat", "verbose"]),
    OPT(["--since"], "시작 시각 지정", "TIME", ["today", "1 hour ago", "yesterday"]), OPT(["--until"], "종료 시각 지정", "TIME", ["now", "today"]),
    OPT(["--no-pager"], "페이지 뷰어 사용 안 함"), OPT(["--list-boots"], "부팅 목록 표시")
  ],
  grep: [
    OPT(["-i", "--ignore-case"], "대소문자 구분 없이 검색"), OPT(["-n", "--line-number"], "줄 번호 표시"),
    OPT(["-v", "--invert-match"], "일치하지 않는 줄 표시"), OPT(["-E", "--extended-regexp"], "확장 정규식 사용"),
    OPT(["-F", "--fixed-strings"], "문자열을 정규식이 아닌 고정 문자열로 검색"), OPT(["-r", "--recursive"], "하위 경로를 대상으로 검색(가상 데이터만)"),
    OPT(["-c", "--count"], "일치한 줄 수만 표시"), OPT(["-l", "--files-with-matches"], "일치 항목이 있는 파일명 표시(샘플)"),
    OPT(["-w", "--word-regexp"], "단어 단위 일치"), OPT(["-o", "--only-matching"], "일치한 부분만 표시"),
    OPT(["-A", "--after-context"], "일치한 줄 뒤에 표시할 줄 수", "COUNT", ["1", "2", "3"]),
    OPT(["-B", "--before-context"], "일치한 줄 앞에 표시할 줄 수", "COUNT", ["1", "2", "3"]),
    OPT(["-C", "--context"], "앞뒤 문맥 줄 수", "COUNT", ["1", "2", "3"]),
    OPT(["--color", "--colour"], "검색어 강조 방식(--color 또는 --color=WHEN)", "WHEN", ["never", "always", "auto"], true, "auto")
  ],
  ufw: [OPT("--dry-run", "변경 없이 명령 결과 미리보기(조회 전용 시뮬레이션)")],
  iptables: [
    OPT("-L", "규칙 목록 표시(조회 전용)"), OPT("-S", "규칙을 명령 형식으로 표시(조회 전용)"),
    OPT("-n", "주소·포트를 숫자로 표시"), OPT("-v", "상세 카운터 정보 표시"),
    OPT("-t", "테이블 지정", "TABLE", ["filter", "nat", "mangle", "raw"]), OPT("-x", "정확한 숫자 표시"),
    OPT("--line-numbers", "규칙 번호 표시")
  ],
  systemctl: [
    OPT("--failed", "실패 상태의 유닛 표시"), OPT("--all", "비활성 유닛을 포함한 전체 목록"),
    OPT("--type", "유닛 종류 필터", "TYPE", ["service", "socket", "target", "timer"]),
    OPT("--state", "list-units의 active state 또는 list-unit-files의 enablement state 필터", "STATE", ["active", "failed", "inactive", "enabled", "disabled", "static", "masked"]), OPT("--no-pager", "페이지 뷰어 사용 안 함"),
    OPT("--full", "잘리지 않은 설명 표시"), OPT("--plain", "장식 없이 목록 표시")
  ],
  last: [OPT("-n", "표시할 로그인 기록 수", "COUNT", ["5", "10", "20"]), OPT("-a", "호스트명과 사용자명을 마지막 열에 표시"), OPT("-F", "전체 필드 표시"), OPT("-x", "시스템 종료 기록 포함"), OPT("-w", "전체 사용자명·도메인 표시")],
  who: [OPT("-a", "모든 정보 표시"), OPT("-b", "마지막 시스템 부팅 시간"), OPT("-d", "종료된 프로세스 표시"), OPT("-H", "열 제목 표시"), OPT("-m", "현재 터미널 사용자만 표시"), OPT("-q", "로그인 사용자 이름과 수만 표시"), OPT("-r", "현재 런레벨 표시"), OPT("-u", "유휴 시간 표시"), OPT("-T", "터미널 상태 표시")],
  ps: [OPT(["-e", "-A"], "모든 프로세스 표시"), OPT("-f", "전체 형식 목록"), OPT("-u", "사용자별 필터", "USER", ["root", "www-data", "app"]), OPT("-p", "PID 필터", "PID", ["1", "522", "610"]), OPT("-o", "출력 열 지정", "FORMAT", ["pid,comm", "pid,user,comm", "user,pid,%cpu,%mem,comm"]), OPT("--sort", "정렬 기준", "KEY", ["pid", "%cpu", "%mem"]), OPT("-a", "터미널과 연결된 프로세스 표시"), OPT("-x", "터미널이 없는 프로세스 포함"), OPT("-r", "실행 중인 프로세스만 표시")],
  lsof: [OPT("-i", "네트워크 파일·소켓 표시(선택적으로 TCP/UDP/포트 범위를 지정)", null), OPT("-P", "포트 이름을 숫자로 표시"), OPT("-n", "호스트 이름 해석 생략"), OPT("-p", "PID 필터", "PID", ["1", "522"]), OPT("-u", "사용자 필터", "USER", ["root", "www-data"]), OPT("-c", "명령 이름 필터", "COMMAND", ["nginx", "sshd"]), OPT("-t", "PID만 표시"), OPT("-a", "선택 조건을 AND로 결합")],
  df: [OPT("-h", "사람이 읽기 쉬운 단위 표시"), OPT("-H", "1000 기준 단위 표시"), OPT("-T", "파일 시스템 종류 표시"), OPT("-i", "inode 사용량 표시"), OPT("-P", "POSIX 형식으로 표시"), OPT("-k", "1024 바이트 단위 표시"), OPT("-m", "메가바이트 단위 표시")],
  free: [OPT("-b", "바이트 단위 표시"), OPT("-k", "키비바이트 단위 표시"), OPT("-m", "메비바이트 단위 표시"), OPT("-g", "기비바이트 단위 표시"), OPT("-h", "사람이 읽기 쉬운 단위 표시"), OPT("-t", "합계 행 표시"), OPT("-w", "넓은 형식 표시"), OPT("-l", "낮은 메모리 통계 표시")],
  uptime: [OPT("-p", "사람이 읽기 쉬운 가동 시간 표시"), OPT("-s", "시작 시각 표시")],
  fingerprint: [OPT("--headers", "응답 헤더 정보 포함"), OPT("--tls", "TLS 구성 정보 포함"), OPT("--summary", "요약만 표시")],
  webobserve: [OPT("--headers", "HTTP 보안 헤더 관찰"), OPT("--tls", "TLS 설정 요약"), OPT("--cookies", "쿠키 속성 관찰(값은 샘플)"), OPT("--summary", "요약만 표시")],
  "auth-audit": [OPT("--summary", "인증 이벤트 요약"), OPT("--failed", "실패 이벤트만 표시"), OPT("--since", "조회 시작 시점", "TIME", ["1h", "24h", "7d"]), OPT("--source", "가상 출처 필터", "SOURCE", ["test-client", "lab-client"])],
  "mail-inspect": [OPT("--headers", "메일 헤더 분석"), OPT("--links", "링크 표시 문자열 분석"), OPT("--summary", "요약 출력")],
  "ioc-check": [OPT("--dataset", "훈련 데이터셋 선택", "NAME", ["training", "sample"]), OPT("--summary", "일치 항목 요약"), OPT("--type", "지표 종류 선택", "TYPE", ["ip", "domain", "hash"])],
  timeline: [OPT("--last", "최근 기간 지정", "PERIOD", ["1h", "24h", "7d"]), OPT("--source", "가상 이벤트 출처 필터", "SOURCE", ["auth", "web", "system", "network"]), OPT("--format", "출력 형식", "FORMAT", ["text", "json"])],
  "event-view": [OPT("--recent", "최근 이벤트 표시"), OPT("--severity", "위험도 필터", "LEVEL", ["low", "medium", "high"]), OPT("--limit", "표시 개수", "COUNT", ["10", "20", "50"])],
  "log-correlate": [OPT("--window", "분석 시간 범위", "PERIOD", ["15m", "1h", "24h"]), OPT("--source", "가상 출처 필터", "SOURCE", ["auth", "web", "system", "network"]), OPT("--summary", "요약만 표시")],
  whois: [OPT("-h", "WHOIS 서버 지정", "SERVER", ["whois.iana.org", "whois.verisign-grs.com"]), OPT("-p", "WHOIS 서버 포트 지정", "PORT", ["43"]), OPT("-H", "등록기관 법적 안내 생략"), OPT("-I", "IANA WHOIS referral 경로 사용(Debian whois 호환 옵션)"), OPT("-v", "상세 결과 표시")],
  nslookup: [OPT("-debug", "디버그 정보 표시"), OPT("-d", "디버그 모드"), OPT("-type", "조회 레코드 종류", "TYPE", ["A", "AAAA", "MX", "NS", "TXT"]), OPT("-timeout", "조회 제한 시간", "SECONDS", ["2", "5", "10"]), OPT("-retry", "재시도 횟수", "COUNT", ["1", "2", "3"]), OPT("-port", "DNS 포트 지정", "PORT", ["53", "5353"]), OPT("-vc", "가상 TCP 조회 방식 표시"), OPT("-recurse", "재귀 조회 사용 표시"), OPT("-norecurse", "재귀 조회 사용 안 함 표시")],
  host: [OPT("-a", "일반 및 역방향 레코드 요약"), OPT("-t", "레코드 종류 지정", "TYPE", ["A", "AAAA", "MX", "NS", "TXT"]), OPT("-4", "IPv4 질의 형식"), OPT("-6", "IPv6 질의 형식"), OPT("-v", "상세 출력"), OPT("-r", "재시도 없이 표시"), OPT("-W", "대기 제한 시간", "SECONDS", ["2", "5", "10"]), OPT("-R", "재시도 횟수", "COUNT", ["1", "2", "3"])],
  ls: [OPT("-a", "숨김 항목을 포함"), OPT("-l", "상세 목록 표시"), OPT("-h", "사람이 읽기 쉬운 크기 표시"), OPT("-R", "하위 디렉터리까지 표시(가상 트리 제한)")],
  cat: [OPT("-n", "줄 번호 표시"), OPT("-b", "비어 있지 않은 줄에 번호 표시"), OPT("-A", "제어 문자 표시")],
  head: [OPT("-n", "표시할 줄 수", "COUNT", ["5", "10", "20"])],
  tail: [OPT("-n", "표시할 마지막 줄 수", "COUNT", ["5", "10", "20"])],
  tree: [OPT("-a", "숨김 항목 포함"), OPT("-L", "최대 깊이", "LEVEL", ["1", "2", "3", "4"])],
  hostname: [OPT("-s", "짧은 호스트 이름 표시"), OPT("-f", "정규화된 호스트 이름 표시(훈련 데이터)"), OPT("-i", "호스트의 단일 주소 표시"), OPT("-I", "인터페이스 주소 표시")],
  uname: [OPT("-a", "전체 시스템 정보 표시"), OPT("-s", "커널 이름 표시"), OPT("-n", "호스트 이름 표시"), OPT("-r", "커널 릴리스 표시"), OPT("-m", "하드웨어 이름 표시"), OPT("-o", "운영체제 표시")],
  id: [OPT("-u", "사용자 ID 표시"), OPT("-g", "기본 그룹 ID 표시"), OPT("-G", "모든 그룹 ID 표시"), OPT("-n", "숫자 대신 이름 표시"), OPT("-r", "실제 ID 표시")],
  "scope-check": [OPT("--target", "승인된 실습 대상", "HOST", [LAB_HOST]), OPT("--approval", "승인 상태 확인", "STATUS", ["approved", "pending"]), OPT("--ticket", "점검 의뢰 번호", "ID", ["LAB-2026-001"])],
  "asset-inventory": [OPT("--scope", "승인된 점검 범위", "SCOPE", ["approved", "training"]), OPT("--format", "목록 출력 형식", "FORMAT", ["table", "json", "csv"])],
  "service-review": [OPT("--profile", "점검 기준", "PROFILE", ["baseline", "strict"]), OPT("--include-process", "관련 프로세스 정보 포함"), OPT("--only-exposed", "외부 노출 후보만 표시")],
  "web-audit": [OPT("--profile", "웹 점검 기준", "PROFILE", ["baseline", "owasp"]), OPT("--headers", "보안 헤더 확인"), OPT("--cookies", "쿠키 보안 속성 확인"), OPT("--forms", "폼·입력 지점 목록 확인"), OPT("--api", "API 접근 제어 설정 확인")],
  "tls-audit": [OPT("--host", "점검 대상 호스트", "HOST", [LAB_HOST]), OPT("--profile", "TLS 점검 기준", "PROFILE", ["baseline", "strict"]), OPT("--certificate", "인증서 정보 확인"), OPT("--protocols", "프로토콜 지원 현황 확인"), OPT("--ciphers", "암호군 구성 확인")],
  "access-review": [OPT("--profile", "인증·권한 점검 기준", "PROFILE", ["baseline", "strict"]), OPT("--roles", "역할과 권한 경계 확인"), OPT("--sessions", "세션 수명 정책 확인"), OPT("--mfa", "다중 인증 적용 현황 확인")],
  "input-review": [OPT("--profile", "입력 검증 점검 기준", "PROFILE", ["baseline", "owasp"]), OPT("--encoding", "출력 인코딩 설정 확인"), OPT("--validation", "서버 측 검증 원칙 확인"), OPT("--errors", "오류 메시지 노출 검토")],
  "api-review": [OPT("--profile", "API 점검 기준", "PROFILE", ["baseline", "owasp"]), OPT("--roles", "역할별 접근 허용·거부 행렬 검토"), OPT("--ownership", "객체 소유권·테넌트 경계 검토"), OPT("--workflow", "업무 단계·상태 전이 규칙 검토")],
  "vuln-review": [OPT("--profile", "취약점 검토 기준", "PROFILE", ["baseline", "owasp"]), OPT("--severity", "표시할 심각도", "LEVEL", ["low", "medium", "high", "critical"]), OPT("--category", "검토 범주", "CATEGORY", ["web", "auth", "service", "tls"])],
  "evidence-collect": [OPT("--finding", "증거를 연결할 발견 ID", "ID", ["WEB-001", "AUTH-001", "SVC-001", "TLS-001"]), OPT("--source", "증거 출처", "SOURCE", ["headers", "config", "logs"]), OPT("--redact", "민감정보 마스킹")],
  "finding-add": [OPT("--id", "발견 사항 ID", "ID", ["WEB-001", "AUTH-001", "SVC-001", "TLS-001"]), OPT("--severity", "심각도", "LEVEL", ["info", "low", "medium", "high", "critical"]), OPT("--title", "발견 사항 제목", "TEXT", ["CSP missing", "MFA gap", "Unexpected service"])],
  "remediation-plan": [OPT("--finding", "개선할 발견 ID", "ID", ["WEB-001", "AUTH-001", "SVC-001", "TLS-001"]), OPT("--owner", "담당 팀", "TEAM", ["appsec", "platform", "identity"]), OPT("--priority", "개선 우선순위", "LEVEL", ["P1", "P2", "P3"])],
  retest: [OPT("--finding", "재점검할 발견 ID", "ID", ["WEB-001", "AUTH-001", "SVC-001", "TLS-001"]), OPT("--check", "재점검 기준", "CHECK", ["headers", "auth", "service", "tls"]), OPT("--regression", "기본 회귀 항목 포함")],
  "assessment-status": [OPT("--verbose", "단계별 상세 상태 표시")],
  "intrusion-model": [OPT("--phase", "가상 시스템 침해 단계", "PHASE", ["recon", "initial-access", "privilege-change", "persistence", "command-channel", "impact"])],
  "system-map": [OPT("--detail", "시스템 구성 요소 상세 표시"), OPT("--format", "구성도 표시 형식", "FORMAT", ["text", "json"])],
  "access-path-model": [OPT("--case", "가상 접근 통제 사례", "CASE", ["weak-boundary", "stale-session", "overbroad-role"])],
  "privilege-indicators": [OPT("--summary", "권한 변경 흔적 요약"), OPT("--since", "가상 조회 기간", "PERIOD", ["1h", "24h", "7d"])],
  "system-impact": [OPT("--scope", "가상 영향 범위", "SCOPE", ["training", "endpoint", "service"]), OPT("--cia", "기밀성·무결성·가용성 분류")],
  report: [OPT("--format", "보고서 형식", "FORMAT", ["text", "markdown", "json"]), OPT("--include-evidence", "증거 목록 포함"), OPT("--include-limitations", "점검 한계와 제약 포함")]
};

const COMMAND_DESCRIPTIONS = {
  nmap: "Nmap 가상 자산·서비스 확인", ip: "IP 주소·인터페이스·라우팅 정보", ss: "소켓 상태", netstat: "네트워크 통계",
  ping: "연결 상태 예시", traceroute: "가상 네트워크 경로", dig: "DNS 응답 샘플", curl: "가상 HTTP 응답 헤더",
  journalctl: "시스템 로그 샘플", grep: "샘플 로그 검색", ufw: "방화벽 상태", iptables: "방화벽 규칙 목록",
  systemctl: "서비스 상태", last: "로그인 기록", who: "현재 로그인 사용자", ps: "프로세스 목록",
  lsof: "열린 파일·소켓 목록", df: "파일 시스템 사용량", free: "메모리 사용량", uptime: "가동 시간",
  fingerprint: "기술 정보 식별", webobserve: "웹 응답 관찰", "auth-audit": "인증 이벤트 분석", "mail-inspect": "훈련용 메일 분석",
  "ioc-check": "훈련용 위협 지표 대조", timeline: "사고 이벤트 타임라인", "event-view": "가상 보안 이벤트", "log-correlate": "가상 로그 연관 분석",
  "backdoor-lifecycle": "실행 불가능한 백도어 개념 시나리오", "backdoor-hunt": "합성 백도어 흔적 탐지", "persistence-indicators": "지속성 흔적 샘플", "command-channel-model": "명령 통신 관측 지표", "impact-assess": "가상 침해 영향 분석",
  "scope-check": "점검 범위 및 승인 확인", "asset-inventory": "승인 범위 자산 목록", "service-review": "서비스 노출·필요성 검토", "web-audit": "웹 보안 구성 점검", "tls-audit": "TLS 구성 점검", "access-review": "인증·권한 검토", "input-review": "입력 검증·출력 인코딩 점검", "api-review": "API 권한·소유권·업무 규칙 검토", "vuln-review": "정적 증거 기반 취약점 분류", "evidence-collect": "발견 사항 증거 기록", "finding-add": "취약점 발견 사항 등록", "remediation-plan": "개선 권고 계획", retest: "개선 후 재점검", "assessment-status": "모의해킹 진행 상태", "intrusion-model": "시스템 침해 단계 가상 모델", "system-map": "가상 시스템 구성도", "access-path-model": "접근 경계 위험 사례", "privilege-indicators": "권한 변경 흔적", "system-impact": "시스템 침해 영향 분석"
};

function getOptionDefinition(command, flag) {
  const definitions = OPTION_CATALOG[command] || [];
  const exact = String(flag);
  return definitions.find(def => def.flags.some(alias => alias === exact));
}

function tokenize(raw) {
  // 작은따옴표·큰따옴표와 백슬래시 이스케이프를 지원하는 간단한 셸 토크나이저
  const tokens = [];
  const text = String(raw || "");
  let token = "", quote = null, escaped = false, active = false;
  for (const char of text) {
    if (escaped) { token += char; escaped = false; active = true; continue; }
    if (char === "\\" && quote !== "'") { escaped = true; active = true; continue; }
    if (quote) {
      if (char === quote) quote = null;
      else token += char;
      active = true;
      continue;
    }
    if (char === "'" || char === '"') { quote = char; active = true; continue; }
    if (/\s/.test(char)) {
      if (active) { tokens.push(token); token = ""; active = false; }
    } else { token += char; active = true; }
  }
  if (escaped) token += "\\";
  if (active) tokens.push(token);
  return tokens;
}

function parseCommandOptions(command, rawArgs) {
  const definitions = OPTION_CATALOG[command] || [];
  const aliases = new Map();
  definitions.forEach(def => def.flags.forEach(flag => aliases.set(flag, def)));
  const parsed = { options: [], values: {}, positionals: [], errors: [], definitions };
  let optionsEnded = false;
  const args = [...rawArgs];
  const pushOption = (def, value = true) => {
    parsed.options.push({ flag: def.flags[0], value, description: def.description });
    const repeatable = (command === "grep" && ["-e", "-f"].includes(def.flags[0]))
      || (command === "curl" && ["-H", "-d"].includes(def.flags[0]));
    if (repeatable) {
      if (!Array.isArray(parsed.values[def.flags[0]])) parsed.values[def.flags[0]] = [];
      parsed.values[def.flags[0]].push(value);
    } else parsed.values[def.flags[0]] = value;
  };
  for (let i = 0; i < args.length; i++) {
    const original = args[i];
    const lower = original;
    if (optionsEnded) { parsed.positionals.push(original); continue; }
    if (original === "--") { optionsEnded = true; continue; }
    if (!/^-|^\+/.test(original) || original === "-") {
      parsed.positionals.push(original);
      continue;
    }

    if (command === "nmap" && original === "-p-") {
      const allPorts = aliases.get("-p-");
      if (allPorts) { pushOption(allPorts); continue; }
    }
    let lookup = lower;
    let attached = null;
    const equalsAt = original.indexOf("=");
    if (equalsAt > 0 && original.startsWith("--")) {
      lookup = original.slice(0, equalsAt);
      attached = original.slice(equalsAt + 1);
    } else if (equalsAt > 0 && /^-[A-Za-z]=$/.test(original.slice(0, equalsAt + 1))) {
      const shortLookup = original.slice(0, equalsAt);
      const shortDefinition = aliases.get(shortLookup);
      if (shortDefinition && shortDefinition.optionalValue) {
        lookup = shortLookup;
        attached = original.slice(equalsAt + 1);
      }
    }
    // lsof의 -i는 인수 없이도 유효하며 -iTCP:443 같은 결합형 필터도 허용합니다.
    if (command === "lsof" && original === "-i" && i + 1 < args.length && /^(?:[46])?(?:(?:TCP|UDP))?(?:@[^:]+)?(?::[0-9,*-]+)?$/i.test(args[i + 1])) {
      const lsofDef = aliases.get("-i");
      if (lsofDef) { pushOption(lsofDef, args[++i]); continue; }
    }
    if (command === "lsof" && /^-i(?:[46])?(?:TCP|UDP)?(?:@[^:]+)?(?::[0-9,*-]+)?$/i.test(original)) {
      const lsofDef = aliases.get("-i");
      if (lsofDef) { pushOption(lsofDef, original.length > 2 ? original.slice(2) : true); continue; }
    }
    let def = aliases.get(lookup);
    if (def) {
      let value = true;
      if (def.value) {
        if (attached !== null) value = attached;
        else if (def.optionalValue) value = def.optionalDefault;
        else if (i + 1 < args.length && ( !args[i + 1].startsWith("-") || /^-\d/.test(args[i + 1]) )) value = args[++i];
        else { parsed.errors.push(`${def.flags[0]} 옵션에는 ${def.value} 값이 필요합니다.`); continue; }
      } else if (attached !== null) {
        parsed.errors.push(`${def.flags[0]} 옵션은 별도 값을 받지 않습니다.`);
        continue;
      }
      pushOption(def, value);
      continue;
    }

    // -p80, -c4 형태의 값 붙이기
    if (original.startsWith("-") && !original.startsWith("--")) {
      const attachedCandidate = definitions
        .filter(item => item.value)
        .flatMap(item => item.flags.filter(flag => /^-[A-Za-z]$/.test(flag)).map(flag => ({ item, flag })))
        .sort((a, b) => b.flag.length - a.flag.length)
        .find(entry => original.startsWith(entry.flag) && original.length > entry.flag.length);
      if (attachedCandidate) {
        pushOption(attachedCandidate.item, original.slice(attachedCandidate.flag.length));
        continue;
      }

      // -tuln 또는 curl -sSL 같은 단일 문자 옵션 묶음
      let clusterOkay = true;
      const cluster = original.slice(1);
      const clusterDefs = [];
      for (let j = 0; j < cluster.length; j++) {
        const shortFlag = `-${cluster[j]}`;
        const shortDef = aliases.get(shortFlag);
        if (!shortDef) { clusterOkay = false; break; }
        if (shortDef.value) {
          const rest = cluster.slice(j + 1);
          let value = rest;
          if (!value) {
            if (i + 1 < args.length && !args[i + 1].startsWith("-")) value = args[++i];
            else { parsed.errors.push(`${shortDef.flags[0]} 옵션에는 ${shortDef.value} 값이 필요합니다.`); clusterOkay = false; break; }
          }
          clusterDefs.push({ def: shortDef, value });
          j = cluster.length;
        } else clusterDefs.push({ def: shortDef, value: true });
      }
      if (clusterOkay) clusterDefs.forEach(entry => pushOption(entry.def, entry.value));
      else parsed.errors.push(`지원하지 않거나 잘못된 옵션: ${original}`);
      continue;
    }
    parsed.errors.push(`지원하지 않는 옵션: ${original}`);
  }
  return parsed;
}

function getOptionSummary(parsed) {
  if (!parsed.options.length) return "(기본 옵션)";
  return parsed.options.map(item => item.value === true ? item.flag : `${item.flag} ${item.value}`).join(" ");
}

function formatCommandHelp(command) {
  const defs = OPTION_CATALOG[command] || [];
  if (command === "nmap") {
    const lines = [
      "NMAP — HACKHUB LAB SIMULATOR",
      "Usage: nmap [SCAN TYPE] [OPTIONS] TARGET",
      "이 프로그램은 실제 Nmap이 아니라 고정된 훈련 데이터만 출력합니다.",
      "",
      "[SCAN TYPE]"
    ];
    const groups = [
      ["-sS", "TCP SYN 스캔 유형"], ["-sT", "TCP 연결 스캔 유형"], ["-sU", "UDP 스캔 유형"],
      ["-sA", "TCP ACK 결과 유형"], ["-sW", "TCP Window 결과 유형"], ["-sM", "TCP Maimon 결과 유형"],
      ["-sN", "TCP Null 결과 유형"], ["-sF", "TCP FIN 결과 유형"], ["-sX", "TCP Xmas 결과 유형"],
      ["-sO", "IP 프로토콜 목록 유형"], ["-sL", "대상 목록만 표시"], ["-sn", "포트 표 없이 호스트 상태 샘플 표시"],
      ["-Pn", "호스트 검색 단계를 생략한 것으로 표시"]
    ];
    groups.forEach(([flag, desc]) => lines.push(`  ${flag.padEnd(20)} ${desc}`));
    lines.push("", "[PORT SELECTION]");
    lines.push("  -p <ports>           지정한 포트만 선택 (예: -p 80 또는 -p 22,80,443)");
    lines.push("  -p-                  1~65535 범위 선택");
    lines.push("  -F                   빠른 포트 샘플");
    lines.push("  --top-ports <count>  상위 포트 샘플 개수");
    lines.push("  --exclude-ports <p>  지정 포트 제외");
    lines.push("", "[SERVICE / OS DETAILS]");
    lines.push("  -sV                  서비스 이름과 버전 열 표시");
    lines.push("  -O                   운영체제 추정 정보 표시");
    lines.push("  -A                   -sV와 -O 등 종합 정보 표시");
    lines.push("  --version-intensity 0..9  버전 탐지 강도 설명값");
    lines.push("  --version-light / --version-all  버전 탐지 강도 별칭(-sV 필요)");
    lines.push("  --osscan-guess       OS 후보 추정 정보 표시(-O 필요)");
    lines.push("", "[OUTPUT / TIMING]");
    lines.push("  -n / -R              이름 해석 생략 / 샘플 이름 해석");
    lines.push("  -4 / -6              IPv4 / IPv6 표시 형식");
    lines.push("  -r                   포트 번호 오름차순 표시");
    lines.push("  -v / -vv / -d        상세 / 더 상세 / 진단 메시지");
    lines.push("  -T0 ... -T5          타이밍 템플릿 값 표시");
    lines.push("  --open               열린 상태 항목만 표시");
    lines.push("  --reason             상태 판정 이유 표시");
    lines.push("  --packet-trace       합성 패킷 설명 표시(패킷 전송 없음)");
    lines.push("  --traceroute         합성 경로 표시");
    lines.push("  -h / --help          이 도움말 표시");
    lines.push("", "[EXAMPLES — LOCAL FIXTURE ONLY]");
    lines.push("  nmap -O training-target.local");
    lines.push("  nmap -sV -p 80 training-target.local");
    lines.push("  nmap -sV -p 22,80,443 training-target.local");
    lines.push("  nmap -sU -p 53 training-target.local");
    lines.push("  nmap -p- training-target.local");
    lines.push("", "[IMPORTANT]");
    lines.push("  -O는 OS 탐지 옵션이며 포트 선택 옵션이 아닙니다.");
    lines.push("  Nmap은 -p를 지정하지 않으면 기본 포트 집합을 스캔합니다.");
    lines.push("  -sV는 발견된 서비스의 버전 정보를 추가로 확인합니다.");
    lines.push("  -p 80을 지정하면 샘플 결과도 80/tcp만 표시합니다.");
    lines.push("  [SIMULATION] no packets, DNS queries, or processes are run.");
    lines.push("", `[OPTION CATALOG: ${defs.length} entries]`);
    defs.forEach(def => lines.push(`  ${def.flags.join(", ")}${def.value ? ` <${def.value}>` : ""}  ${def.description}`));
    return lines;
  }
  const lines = [`${command}: 지원 옵션 안내 (학습용 시뮬레이터)`, `사용법: ${command} [OPTIONS] [ARGUMENTS]`, ""];
  if (!defs.length) lines.push("이 명령은 옵션 사전이 등록되어 있지 않습니다.");
  defs.forEach(def => lines.push(`  ${def.flags.join(", ")}${def.value ? ` <${def.value}>` : ""}  ${def.description}`));
  lines.push("", "※ 등록된 옵션만 파싱하며, 출력은 가상 데이터입니다.");
  return lines;
}

const VIRTUAL_FILES = {
  "/home/analyst/README.txt": "HACKHUB LAB analyst workspace\nAll files are synthetic examples.\nUse help to inspect simulated commands.\n",
  "/home/analyst/notes.txt": "Training note: preserve evidence before containment.\nNever run unknown files.\n",
  "/home/analyst/patterns.txt": "Failed password\nlegacy-sync\nbaseline mismatch\n",
  "/home/analyst/dates.txt": "2026-11-28\n2026-11-29\n2026-11-30\n",
  "/home/learner/README.txt": "HACKHUB LAB learner workspace\nThis environment has no real shell or network access.\n",
  "/etc/hostname": "training-target\n",
  "/etc/os-release": "NAME=\"HACKHUB Training OS\"\nVERSION=\"1.0 (SIMULATION)\"\nID=hackhub-lab\n",
  "/var/log/auth.log": "Nov 30 09:12:10 training sshd: Failed password for invalid user guest from 198.51.100.23 port 42001 (sample)\nNov 30 09:12:12 training sshd: Failed password for analyst from 198.51.100.23 port 42002 (sample)\nNov 30 09:12:15 training sshd: Accepted publickey for analyst from 192.0.2.25 port 42003 (sample)\n",
  "/var/log/syslog": "Nov 30 09:14:03 training systemd: legacy-sync.service state changed (sample)\nNov 30 09:16:20 training integrity-monitor: baseline mismatch recorded (sample)\nNov 30 09:19:01 training network-monitor: periodic outbound indicator 203.0.113.77 (sample)\n",
  "/opt/lab/services/inventory.txt": "nginx.service · expected · active\nsshd.service · expected · active\nlegacy-sync.service · unexpected · sample indicator only\n",
  "/opt/lab/integrity/manifest.txt": "baseline: training-image-v1\nfile: /opt/lab/vendor-sync/agent.meta\nexpected: SHA256:TRAINING-BASELINE\nobserved: SHA256:SAMPLE-MISMATCH\n",
  "/opt/lab/vendor-sync/agent.meta": "SYNTHETIC INDICATOR RECORD ONLY\nNo executable content. No startup mechanism. No network capability.\nlabel: unauthorized-service-artifact\n"
};
const VIRTUAL_DIRS = {
  "/": ["bin/", "etc/", "home/", "opt/", "tmp/", "var/"],
  "/bin": ["cat", "cd", "echo", "grep", "head", "ls", "pwd", "tail", "tree"],
  "/etc": ["hostname", "os-release"],
  "/home": ["analyst/", "learner/"],
  "/home/analyst": ["README.txt", "notes.txt", "patterns.txt", "dates.txt"],
  "/home/learner": ["README.txt"],
  "/opt": ["lab/"],
  "/opt/lab": ["integrity/", "services/", "vendor-sync/"],
  "/opt/lab/integrity": ["manifest.txt"],
  "/opt/lab/services": ["inventory.txt"],
  "/opt/lab/vendor-sync": ["agent.meta"],
  "/tmp": [],
  "/var": ["log/"],
  "/var/log": ["auth.log", "syslog"]
};
function normalizeVirtualPath(inputPath, base = state.cwd) {
  const raw = String(inputPath || "");
  const source = raw.startsWith("/") ? raw : `${base}/${raw}`;
  const parts = [];
  for (const part of source.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") parts.pop();
    else parts.push(part);
  }
  return `/${parts.join("/")}`;
}
function virtualFileContents(path) { return Object.prototype.hasOwnProperty.call(VIRTUAL_FILES, path) ? VIRTUAL_FILES[path] : null; }
function listVirtualDir(path, showHidden = false) {
  const entries = VIRTUAL_DIRS[path];
  if (!entries) return null;
  const output = [...entries];
  if (showHidden) {
    const hidden = { "/home/analyst": [".bashrc", ".profile"], "/home/learner": [".bashrc", ".profile"], "/opt/lab": [".integrity-state"], "/tmp": [".session-note"] };
    output.unshift(...(hidden[path] || []));
  }
  return output;
}
function printVirtualFile(path, mode, count, numbered = false) {
  const contents = virtualFileContents(path);
  if (contents === null) return [`cat: ${path}: 가상 파일을 찾을 수 없습니다.`, "읽을 수 있는 실습 자료는 ls /var/log 또는 tree /opt/lab로 확인하세요."];
  let rows = contents.replace(/\n$/, "").split("\n");
  if (mode === "head") rows = rows.slice(0, count);
  if (mode === "tail") rows = rows.slice(-count);
  if (numbered) rows = rows.map((line, index) => `${String(index + 1).padStart(3, " ")}  ${line}`);
  return rows;
}
function shellBuiltin(command, rawArgs, parsed, white) {
  const args = parsed.positionals;
  const flags = new Set(parsed.options.map(item => item.flag));
  const values = parsed.values;
  const ok = lines => ({ lines, error: false });
  const fail = lines => ({ lines, error: true });
  const user = white ? "analyst" : "learner";
  if (command === "pwd") return ok([state.cwd]);
  if (command === "whoami") return ok([user]);
  if (command === "hostname") return ok(["training-target"]);
  if (command === "date") return ok(["Mon Nov 30 09:30:00 KST 2026 (training clock)"]);
  if (command === "uname") {
    const fields = { s: "Linux", n: "training-target", r: "6.8.0-hackhub", v: "#1 SMP PREEMPT_DYNAMIC", m: "x86_64", o: "GNU/Linux" };
    if (flags.has("-a")) return ok([`${fields.s} ${fields.n} ${fields.r} ${fields.v} ${fields.m} ${fields.o} (SIMULATION)`]);
    const selected = Object.entries(fields).filter(([key]) => flags.has(`-${key}`)).map(([, value]) => value);
    return ok([selected.join(" ") || `${fields.s} ${fields.n} ${fields.r} ${fields.m}`]);
  }
  if (command === "id") {
    const username = white ? "analyst" : "learner";
    const uid = white ? "1001" : "1002";
    if (flags.has("-G")) return ok([flags.has("-n") ? "lab sudo-sim" : "1001 27"]);
    if (flags.has("-g")) return ok([flags.has("-n") ? "lab" : "1001"]);
    if (flags.has("-u")) return ok([flags.has("-n") ? username : uid]);
    if (flags.has("-r")) return ok([flags.has("-n") ? username : uid, "# real/effective IDs match in this training account"]);
    return ok([`uid=${uid}(${username}) gid=1001(lab) groups=1001(lab),27(sudo-sim)`]);
  }
  if (command === "history") return ok(state.history.map((line, index) => `${String(index + 1).padStart(4, " ")}  ${line}`).concat(state.history.length ? [] : ["(명령 기록이 없습니다.)"]));
  if (command === "echo") return ok([args.join(" ")]);
  if (command === "cd") {
    const destination = args[0] || (white ? "/home/analyst" : "/home/learner");
    const path = normalizeVirtualPath(destination);
    if (!Object.prototype.hasOwnProperty.call(VIRTUAL_DIRS, path)) return fail([`cd: ${destination}: 가상 디렉터리가 없습니다.`]);
    state.cwd = path;
    return ok([]);
  }
  if (command === "ls" || command === "tree") {
    const destination = normalizeVirtualPath(args[0] || state.cwd);
    const entries = listVirtualDir(destination, flags.has("-a"));
    if (!entries) return fail([`${command}: ${args[0] || destination}: 가상 디렉터리가 없습니다.`]);
    if (command === "ls") {
      if (flags.has("-R")) {
        const rows = [`${destination}:`, entries.join("  ") || "(empty)"];
        for (const entry of entries.filter(item => item.endsWith("/"))) {
          const childPath = normalizeVirtualPath(entry, destination);
          const childEntries = listVirtualDir(childPath, flags.has("-a"));
          if (childEntries) rows.push(`${childPath}:`, childEntries.join("  ") || "(empty)");
        }
        return ok(rows);
      }
      if (flags.has("-l")) return ok([`total ${entries.length}`, ...entries.map(name => {
        const size = name.endsWith("/") ? 4096 : 512;
        const shownSize = flags.has("-h") ? (size >= 1024 ? `${(size/1024).toFixed(1)}K` : `${size}B`) : String(size);
        return `${name.endsWith("/") ? "drwxr-xr-x" : "-rw-r--r--"} 1 ${user} lab ${shownSize.padStart(5)} Nov 30 09:00 ${name}`;
      })]);
      return ok([entries.join(flags.has("-1") ? "\n" : "    ") || "(empty)"]);
    }
    const maxDepth = Number(values["-L"] || 3);
    const rows = [destination];
    function walk(path, depth) {
      if (depth >= maxDepth) return;
      const children = listVirtualDir(path, flags.has("-a")) || [];
      children.forEach((entry, index) => {
        const last = index === children.length - 1;
        rows.push(`${"  ".repeat(depth + 1)}${last ? "└── " : "├── "}${entry}`);
        if (entry.endsWith("/")) walk(normalizeVirtualPath(entry, path), depth + 1);
      });
    }
    walk(destination, 0);
    return ok(rows);
  }
  if (command === "cat" || command === "head" || command === "tail") {
    if (!args.length) return fail([`${command}: 파일 경로를 입력하세요.`, "예시: cat /var/log/auth.log"]);
    const path = normalizeVirtualPath(args[0]);
    const count = Math.max(1, Math.min(100, Number(values["-n"] || 10)));
    let rows = printVirtualFile(path, command, count, false);
    if (flags.has("-b") && command === "cat") { let number = 0; rows = rows.map(line => line.trim() ? `${String(++number).padStart(6)}\t${line}` : line); }
    else if (flags.has("-n") && command === "cat") rows = rows.map((line, index) => `${String(index + 1).padStart(6)}\t${line}`);
    if (flags.has("-A") && command === "cat") rows = rows.map(line => `${line.replace(/\t/g, "^I")}$`);
    return ok(rows);
  }
  return null;
}
function incidentStatusLines() {
  const x = state.incident;
  const mark = value => value ? "[DONE]" : "[TODO]";
  return [
    `incident staged       ${mark(x.staged)}`,
    `evidence detected     ${mark(x.detected)}`,
    `host isolated         ${mark(x.hostIsolated)}`,
    `service quarantined   ${mark(x.serviceQuarantined)}`,
    `credentials rotated   ${mark(x.credentialsRotated)}`,
    `integrity verified    ${mark(x.integrityChecked)}`,
    `clean snapshot        ${mark(x.recovered)}`
  ];
}

function runSimulatedCommandCore(raw, white) {
  if (/(^|\s)(?:\||&&|\|\||;|>|<)(?:\s|$)/.test(String(raw))) {
    return { lines: ["이 가상 터미널은 파이프·명령 연결·입출력 리디렉션을 실행하지 않습니다.", "한 번에 가상 명령 하나씩 입력하세요."], error: true };
  }
  const tokens = tokenize(raw);
  const command = (tokens[0] || "").toLowerCase();
  const rawArgs = tokens.slice(1);
  const ok = lines => ({ lines, error: false });
  const fail = lines => ({ lines, error: true });
  if (!command) return ok([""]);
  if (command === "help" || command === "man") {
    const requested = (rawArgs[0] || "").toLowerCase();
    return ok(requested ? formatCommandHelp(requested) : buildHelp(white));
  }
  if (command === "nmap" && rawArgs.length === 0) return ok(formatCommandHelp("nmap"));
  if (rawArgs.includes("--help") || (command === "nmap" && rawArgs.includes("-h")) || (command === "curl" && rawArgs.includes("-h"))) return ok(formatCommandHelp(command));
  if (command === "clear") { const term = document.getElementById("term"); if (term) term.textContent = ""; return ok(["터미널 화면을 지웠습니다."]); }

  const parsed = parseCommandOptions(command, rawArgs);
  if (parsed.errors.length) return fail([...parsed.errors, `도움말: help ${command}`, "Tab 키를 누르면 해당 명령의 옵션 후보를 확인할 수 있습니다."]);
  const args = parsed.positionals;
  const options = parsed.values;
  const flags = new Set(parsed.options.map(item => item.flag));

  const shellResult = shellBuiltin(command, rawArgs, parsed, white);
  if (shellResult) return shellResult;

  // ip 명령: [OPTIONS] OBJECT [COMMAND]
  if (command === "ip") {
    if (flags.has("-V")) return ok(["ip utility, iproute2 (HACKHUB sample build)"]);
    const objectAliases = { a: "address", addr: "address", address: "address", l: "link", link: "link", r: "route", route: "route", n: "neigh", neigh: "neigh", neighbor: "neigh", monitor: "monitor" };
    const objectIndex = args.findIndex(token => Object.prototype.hasOwnProperty.call(objectAliases, token.toLowerCase()));
    if (objectIndex < 0) return fail(["ip [ OPTIONS ] OBJECT { COMMAND | help }", "a / addr / address: address 객체 별칭입니다. -a / --all은 별도의 전역 옵션입니다.", "-p 옵션: -j/--json과 함께 사용하면 JSON을 읽기 좋게 표시합니다.", "예시: ip a", "예시: ip -j -p a", "예시: ip -4 addr show", "예시: ip -a addr show"]);
    const object = objectAliases[args[objectIndex].toLowerCase()];
    const action = (args[objectIndex + 1] || "show").toLowerCase();
    if (object === "route") return ok(["default via 192.0.2.1 dev eth0", "192.0.2.0/24 dev eth0 proto kernel scope link", `# ip route ${action} (SIMULATION)`, `OPTIONS: ${getOptionSummary(parsed)}`]);
    if (object === "link") {
      const linkRows = ["1: lo: <LOOPBACK,UP> mtu 65536 state UNKNOWN", "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 state UP"];
      if (flags.has("-a") || flags.has("-s") || flags.has("-d")) linkRows.push("3: wlan0: <BROADCAST,MULTICAST> state DOWN");
      if (flags.has("-s")) linkRows.push("    RX: bytes 2457812 packets 18420 errors 0 dropped 0", "    TX: bytes 1984200 packets 16221 errors 0 dropped 0");
      if (flags.has("-d")) linkRows.push("    link/ether 02:00:00:00:00:10 brd ff:ff:ff:ff:ff:ff");
      return ok([...linkRows, `# ip link ${action} · ${getOptionSummary(parsed)} · SIMULATION`]);
    }
    if (object === "neigh") return ok(["192.0.2.1 dev eth0 lladdr 02:00:00:00:00:01 REACHABLE", "# 가상 neighbor table"]);
    if (object === "monitor") return ok(["RTNETLINK sample event: eth0 state UP", "# 모니터링은 실시간 연결 없이 정적 예시 1건만 출력"]);
    if (object === "address") {
      if (white) state.assessment.networkReviewed = true;
      const ipv6Only = flags.has("-6");
      const ipv4Only = flags.has("-4");
      if (ipv6Only && ipv4Only) return fail(["ip: -4와 -6은 동시에 선택할 수 없습니다."]);
      const prettyWarning = flags.has("-p") && !flags.has("-j") ? ["주의: ip -p는 -j/--json과 함께 사용할 때 JSON을 보기 좋게 출력합니다."] : [];
      if (flags.has("-j")) {
        const ethAddresses = [];
        if (!ipv6Only) ethAddresses.push({ family: "inet", local: "192.0.2.25", prefixlen: 24 });
        if (!ipv4Only) ethAddresses.push({ family: "inet6", local: "2001:db8::25", prefixlen: 64 });
        const jsonData = [
          { ifname: "lo", operstate: "UNKNOWN", addr_info: [{ family: "inet", local: "127.0.0.1", prefixlen: 8 }] },
          { ifname: "eth0", operstate: "UP", addr_info: ethAddresses }
        ];
        return ok([...prettyWarning, ...(flags.has("-p") ? ["[", ...jsonData.map((item, index) => `  ${JSON.stringify(item)}${index < jsonData.length - 1 ? "," : ""}`), "]"] : [JSON.stringify(jsonData)])]);
      }
      const rows = ["IFACE  STATE    ADDRESS", "lo     UNKNOWN  127.0.0.1/8", "eth0   UP       192.0.2.25/24", "eth0   UP       2001:db8::25/64", "wlan0  DOWN     -"];
      const filtered = rows.filter((line, index) => index === 0 || (!ipv4Only && /:/.test(line) && line.includes("::")) || (!ipv6Only && !line.includes("::")));
      if (flags.has("-s")) filtered.push("RX: packets 18420  bytes 2457812  errors 0  dropped 0", "TX: packets 16221  bytes 1984200  errors 0  dropped 0");
      const allNote = flags.has("-a") ? ["[ip -a] 명령을 지원되는 모든 주소 객체에 적용했습니다."] : [];
      return ok([...allNote, ...prettyWarning, ...filtered, `# ip address ${action} · ${getOptionSummary(parsed)} · SIMULATION`]);
    }
  }

  // Nmap: 실제 도구의 옵션 의미를 반영하되, 로컬 합성 데이터만 표시합니다.
  if (command === "nmap") {
    if (flags.has("-V")) return ok(["Nmap version 7.99 (HACKHUB SIMULATION BUILD)"]);
    const target = args[args.length - 1];
    if (white && !state.assessment.scopeApproved) return fail(["화이트햇 모의해킹 절차에서는 먼저 scope-check --target training-target.local --approval approved를 입력하세요."]);
    if (target && ![LAB_HOST, "local", "localhost"].includes(target)) return fail([`범위 밖 대상은 허용되지 않습니다: ${target}`, `이 시뮬레이터에서 사용할 수 있는 대상: ${LAB_HOST}`, "실제 네트워크 요청은 수행되지 않습니다."]);
    if (!target || target.startsWith("-")) return fail([
      "Nmap: 대상 호스트가 필요합니다.",
      "사용법: nmap [스캔 유형] [옵션] 대상",
      "도움말: nmap --help 또는 help nmap",
      "예시: nmap -O training-target.local",
      "예시: nmap -sV -p 80 training-target.local"
    ]);
    const fixture = [
      { port: 22, proto: "tcp", state: "open", service: "ssh", version: "OpenSSH 9.2 (sample)", reason: "syn-ack" },
      { port: 80, proto: "tcp", state: "open", service: "http", version: "nginx 1.24 (sample)", reason: "syn-ack" },
      { port: 443, proto: "tcp", state: "open", service: "https", version: "nginx 1.24 (sample)", reason: "syn-ack" },
      { port: 3306, proto: "tcp", state: "filtered", service: "mysql", version: "", reason: "no-response" },
      { port: 8080, proto: "tcp", state: "closed", service: "http-proxy", version: "", reason: "reset" },
      { port: 53, proto: "udp", state: "open|filtered", service: "domain", version: "BIND sample", reason: "no-response" }
    ];
    const scanTypeFlags = ["-sS", "-sT", "-sU", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX", "-sO"];
    const activeScanTypes = scanTypeFlags.filter(flag => flags.has(flag));
    if (activeScanTypes.length > 1) return fail([`스캔 유형을 하나만 선택하세요: ${activeScanTypes.join(", ")}`, "예: -sS 또는 -sT 또는 -sU"]);
    const selectedScan = activeScanTypes[0] || "default";

    if (flags.has("-sL") || flags.has("-sn")) {
      const lines = ["Starting Nmap (HACKHUB SIMULATION)", `Nmap report for ${target} (${LAB_IP} sample)`, flags.has("-sL") ? "List scan: target listed; host status was not checked." : "Host discovery sample: host is up.", "Port scan: disabled by -sL/-sn.", "[SIMULATION] 실제 네트워크 패킷은 전송되지 않았습니다."];
      return ok(lines);
    }

    const portSpec = flags.has("-p-") ? "1-65535" : options["-p"] || null;
    const udpMode = selectedScan === "-sU";
    const protocolMode = selectedScan === "-sO";
    const protocolFixture = [
      { number: 1, name: "icmp", state: "supported" },
      { number: 6, name: "tcp", state: "supported" },
      { number: 17, name: "udp", state: "supported" },
      { number: 47, name: "gre", state: "not-observed" }
    ];
    if (protocolMode) {
      let selected = protocolFixture;
      if (portSpec) {
        const request = new Set(String(portSpec).split(",").map(x => Number(x.trim())));
        if ([...request].some(n => !Number.isInteger(n) || n < 0 || n > 255)) return fail(["IP protocol number는 0~255 범위여야 합니다."]);
        selected = selected.filter(item => request.has(item.number));
      }
      const lines = ["Starting Nmap protocol scan (HACKHUB SIMULATION)", `Nmap report for ${target} (${LAB_IP} sample)`, `Options parsed: ${getOptionSummary(parsed)}`, "PROTOCOL  STATE         NAME", ...selected.map(item => `${String(item.number).padEnd(9)} ${item.state.padEnd(13)} ${item.name}`), "[SIMULATION] 합성 프로토콜 목록이며 실제 패킷은 전송되지 않았습니다."];
      return ok(lines);
    }

    let selectedPorts;
    let portSelectionLabel;
    if (portSpec) {
      const requested = new Set();
      const chunks = String(portSpec).split(",");
      for (const rawChunk of chunks) {
        const chunk = rawChunk.trim();
        const protocolPrefix = /^(T|U):/i.exec(chunk);
        const protocol = protocolPrefix ? (protocolPrefix[1].toUpperCase() === "U" ? "udp" : "tcp") : (udpMode ? "udp" : "tcp");
        const numberPart = protocolPrefix ? chunk.slice(protocolPrefix[0].length) : chunk;
        if (/^\d+-\d+$/.test(numberPart)) {
          const [from, to] = numberPart.split("-").map(Number);
          if (from < 1 || to > 65535 || from > to || to - from > 65534) return fail([`잘못된 포트 범위: ${chunk}`, "포트는 1~65535 범위의 숫자 또는 시작-끝 형식이어야 합니다."]);
          fixture.forEach(item => { if (item.proto === protocol && item.port >= from && item.port <= to) requested.add(`${protocol}:${item.port}`); });
        } else if (/^\d+$/.test(numberPart)) {
          const value = Number(numberPart);
          if (value < 1 || value > 65535) return fail([`잘못된 포트 번호: ${chunk}`]);
          requested.add(`${protocol}:${value}`);
        } else return fail([`포트 형식을 해석할 수 없습니다: ${chunk}`, "예시: -p 80 또는 -p 22,80,443 또는 -p T:80,U:53"]);
      }
      selectedPorts = fixture.filter(item => requested.has(`${item.proto}:${item.port}`));
      portSelectionLabel = `explicit: ${portSpec}`;
    } else if (flags.has("-F")) {
      selectedPorts = fixture.filter(item => (udpMode ? [53].includes(item.port) : [22, 80, 443].includes(item.port)) && item.proto === (udpMode ? "udp" : "tcp"));
      portSelectionLabel = "fast scan sample (-F)";
    } else if (flags.has("--top-ports")) {
      const count = Math.max(1, Math.min(1000, Number(options["--top-ports"] || 100)));
      selectedPorts = fixture.slice(0, Math.min(fixture.length, count)).filter(item => item.proto === (udpMode ? "udp" : "tcp"));
      portSelectionLabel = `top ${count} ports (small fixture only)`;
    } else {
      // Nmap 기본값은 프로토콜별 가장 흔한 1,000개 포트입니다. 화면에는 소형 훈련 fixture에 있는 행만 표시합니다.
      selectedPorts = fixture.filter(item => item.proto === (udpMode ? "udp" : "tcp"));
      portSelectionLabel = "Nmap default: top 1,000 ports (display limited to fixture records)";
    }

    if (options["--exclude-ports"]) {
      const excluded = new Set();
      for (const chunk of String(options["--exclude-ports"]).split(",")) {
        const trimmed = chunk.trim();
        if (/^\d+-\d+$/.test(trimmed)) {
          const [from, to] = trimmed.split("-").map(Number);
          fixture.forEach(item => { if (item.port >= from && item.port <= to) excluded.add(`${item.proto}:${item.port}`); });
        } else if (/^\d+$/.test(trimmed)) excluded.add(`${udpMode ? "udp" : "tcp"}:${Number(trimmed)}`);
        else return fail([`제외 포트 형식 오류: ${trimmed}`]);
      }
      selectedPorts = selectedPorts.filter(item => !excluded.has(`${item.proto}:${item.port}`));
    }
    if (flags.has("--open")) selectedPorts = selectedPorts.filter(item => item.state === "open" || item.state === "open|filtered");
    if (flags.has("-r")) selectedPorts.sort((a, b) => a.port - b.port);

    const scanNames = {
      "-sS": "TCP SYN scan (sample)", "-sT": "TCP connect scan (sample)", "-sU": "UDP scan (sample)",
      "-sA": "TCP ACK scan result model (sample)", "-sW": "TCP Window scan result model (sample)",
      "-sM": "TCP Maimon scan result model (sample)", "-sN": "TCP Null scan result model (sample)",
      "-sF": "TCP FIN scan result model (sample)", "-sX": "TCP Xmas scan result model (sample)"
    };
    const scanName = scanNames[selectedScan] || "default TCP port scan (sample)";
    if (white && (flags.has("-sV") || flags.has("-A")) && (portSpec || flags.has("-F") || flags.has("--top-ports"))) state.assessment.nmapReviewed = true;
    const versionRequested = flags.has("-sV") || flags.has("-A");
    const osRequested = flags.has("-O") || flags.has("-A");
    const address = flags.has("-6") ? "2001:db8::10" : LAB_IP;
    const lines = [
      "Starting Nmap (HACKHUB SIMULATION)",
      `Nmap report for ${target} (${address} sample)`,
      `Scan type: ${scanName}`,
      `Options parsed: ${getOptionSummary(parsed)}`,
      `Port selection: ${portSelectionLabel}`
    ];
    if (flags.has("-Pn")) lines.push("Host discovery: skipped by -Pn (sample behavior)");
    else lines.push("Host discovery: default sample check");
    if (flags.has("-n")) lines.push("Name resolution: disabled by -n");
    else if (flags.has("-R")) lines.push(`Name resolution: ${target} → ${address} (sample)`);
    if (flags.has("-T")) lines.push(`Timing template: T${options["-T"]} (display only; no scan timing is performed)`);

    if (versionRequested) lines.push("PORT     STATE          SERVICE       VERSION");
    else lines.push("PORT     STATE          SERVICE");
    if (!selectedPorts.length) lines.push("No matching rows exist in the small training fixture.");
    selectedPorts.forEach(item => {
      const row = `${String(item.port).padStart(5)}/${item.proto} ${item.state.padEnd(14)} ${item.service.padEnd(13)}`;
      lines.push(row + (versionRequested ? (item.version || "(version not identified)") : ""));
      if (flags.has("--reason")) lines.push(`        reason: ${item.reason} (sample)`);
    });
    if (flags.has("-O") || flags.has("-A")) {
      if (options["--max-os-tries"] !== undefined) lines.push(`OS detection retry limit: ${options["--max-os-tries"]} (sample annotation)`);
      const hasOpen = selectedPorts.some(item => item.proto === "tcp" && item.state === "open");
      const hasClosed = selectedPorts.some(item => item.proto === "tcp" && item.state === "closed");
      lines.push("OS detection: enabled by -O/-A");
      if (hasOpen && hasClosed) {
        lines.push("OS guess: Linux-like training image (illustrative sample)");
        if (flags.has("--osscan-guess") || flags.has("--fuzzy")) lines.push("Additional OS candidates: Linux 6.x-like · confidence 91% (illustrative only)");
      } else lines.push("OS guess: insufficient open/closed TCP evidence in this selected sample; result is inconclusive.");
    }
    if (versionRequested && options["--version-intensity"] !== undefined) lines.push(`Version intensity: ${options["--version-intensity"]} (sample annotation)`);
    if (versionRequested && flags.has("--version-light")) lines.push("Version intensity profile: light / level 2");
    if (versionRequested && flags.has("--version-all")) lines.push("Version intensity profile: all probes / level 9 (sample annotation)");
    if ((flags.has("--version-light") || flags.has("--version-all") || flags.has("--version-intensity")) && !versionRequested) lines.push("Note: version intensity only changes an enabled version scan; add -sV or -A to display version results.");
    if (flags.has("-A")) {
      lines.push("NSE summary: safe static training checks only; no NSE scripts are executed.");
      lines.push("Traceroute summary: 192.0.2.1 → 198.51.100.1 → 192.0.2.10 (sample)");
    }
    if (flags.has("--traceroute")) lines.push("TRACEROUTE: 192.0.2.1 → 198.51.100.1 → 192.0.2.10 (documentation ranges)");
    if (flags.has("--osscan-limit") && osRequested && !selectedPorts.some(item => item.state === "open") || flags.has("--osscan-limit") && osRequested && !selectedPorts.some(item => item.state === "closed")) {
      lines.push("OS scan limit: skipped; the selected sample lacks both an open and a closed TCP port.");
    }
    if (flags.has("--version-trace") && versionRequested) lines.push("Version trace: static service-probe summary (no probes sent).");
    if (flags.has("--allports") && versionRequested) lines.push("Version detection exclusion policy: all sample ports included.");
    if (flags.has("--resolve-all")) lines.push(`Resolved aliases: ${target}, ${LAB_HOST} → ${address} (sample)`);
    if (flags.has("--packet-trace")) lines.push("PACKET TRACE: [SIMULATED] SYN → sample response → no packet was actually transmitted.");
    if (flags.has("--stats-every")) lines.push(`Scan statistics interval: ${options["--stats-every"]} (one static summary shown)`);
    if (flags.has("--max-rate") || flags.has("--min-rate") || flags.has("--max-retries") || flags.has("--host-timeout") || flags.has("--scan-delay") || flags.has("--max-scan-delay")) {
      const perf = ["--min-rate", "--max-rate", "--max-retries", "--host-timeout", "--scan-delay", "--max-scan-delay"].filter(key => options[key] !== undefined).map(key => `${key}=${options[key]}`);
      lines.push(`Performance parameters (display only): ${perf.join(", ")}`);
    }
    if (flags.has("-v") || flags.has("-vv")) lines.push(`Verbose summary: ${selectedPorts.length} fixture row(s) displayed.`);
    if (flags.has("-d")) lines.push("Debug summary: parser, option selection, and fixture lookup completed.");
    if (flags.has("-O") && !flags.has("-A")) lines.push("Note: -O enables OS detection; it does not select ports. Nmap's default port scan remains active unless a port selection option changes it.");
    if (!portSpec && !flags.has("-F") && !flags.has("--top-ports")) lines.push("Default-scan note: Nmap normally selects its most common 1,000 ports; this lab displays only matching fixture rows. Use -p to narrow the sample.");
    lines.push("[SIMULATION] All rows are local training fixtures. No packets, DNS lookups, or processes were run.");
    return ok(lines);
  }
  if (command === "ss" || command === "netstat") {
    const sockets = [
      { proto: "tcp", state: "LISTEN", recv: 0, send: 128, local: "0.0.0.0:22", peer: "0.0.0.0:*", process: "sshd", mem: "skmem:(r0,w128)", timer: "timer:(on,10sec,0)" },
      { proto: "tcp", state: "LISTEN", recv: 0, send: 511, local: "0.0.0.0:80", peer: "0.0.0.0:*", process: "nginx", mem: "skmem:(r0,w511)", timer: "timer:(on,20sec,0)" },
      { proto: "tcp", state: "LISTEN", recv: 0, send: 511, local: "0.0.0.0:443", peer: "0.0.0.0:*", process: "nginx", mem: "skmem:(r0,w511)", timer: "timer:(on,20sec,0)" },
      { proto: "udp", state: "UNCONN", recv: 0, send: 0, local: "127.0.0.1:53", peer: "0.0.0.0:*", process: "dns-cache", mem: "skmem:(r0,w0)", timer: "" },
      { proto: "tcp", state: "ESTAB", recv: 0, send: 0, local: "192.0.2.25:52144", peer: "192.0.2.10:443", process: "analyst-client", mem: "skmem:(r1024,w4096)", timer: "timer:(keepalive,30sec,0)" },
      { proto: "tcp", state: "LISTEN", recv: 0, send: 256, local: "[2001:db8::10]:8443", peer: "[::]:*", process: "api-gateway", mem: "skmem:(r0,w256)", timer: "timer:(on,15sec,0)" },
      { proto: "udp", state: "UNCONN", recv: 0, send: 0, local: "[::1]:5353", peer: "[::]:*", process: "mdns", mem: "skmem:(r0,w0)", timer: "" },
      { proto: "unix", state: "ESTAB", recv: 0, send: 0, local: "@/run/app.sock", peer: "@/run/worker.sock", process: "app-server", mem: "skmem:(r256,w256)", timer: "" }
    ];
    if (command === "netstat" && flags.has("-r")) return ok(["Kernel IP routing table (SIMULATION)", "Destination     Gateway       Genmask         Flags Iface", "default         192.0.2.1     0.0.0.0         UG    eth0", "192.0.2.0       0.0.0.0       255.255.255.0 U     eth0"]);
    if (command === "netstat" && flags.has("-i")) return ok(["Kernel Interface table (SIMULATION)", "Iface  MTU  RX-OK RX-ERR TX-OK TX-ERR", "lo     65536 1200  0      1200  0", "eth0   1500  18420 0      16221 0"]);
    if (command === "netstat" && flags.has("-g")) return ok(["IPv4/IPv6 Multicast Group Membership (SIMULATION)", "Interface  RefCnt  Group", "eth0       1       224.0.0.251", "lo         1       ff02::fb"]);
    if (command === "netstat" && flags.has("-s")) return ok(["Protocol statistics (SIMULATION)", "TCP: active opens 42 · failed attempts 3 · segments received 1820", "UDP: datagrams received 91 · no socket 2 · errors 0"]);
    let rows = sockets;
    if (command === "ss") {
      if (flags.has("-x")) rows = rows.filter(row => row.proto === "unix");
      else if (!flags.has("-t") && !flags.has("-u") && !flags.has("-w")) rows = rows.filter(row => row.proto !== "unix");
      if (flags.has("-t") && !flags.has("-u")) rows = rows.filter(row => row.proto === "tcp");
      if (flags.has("-u") && !flags.has("-t")) rows = rows.filter(row => row.proto === "udp");
      if (flags.has("-w")) rows = rows.filter(row => row.proto === "raw");
    } else {
      if (flags.has("-t") && !flags.has("-u")) rows = rows.filter(row => row.proto === "tcp");
      if (flags.has("-u") && !flags.has("-t")) rows = rows.filter(row => row.proto === "udp");
      if (flags.has("-x")) rows = rows.filter(row => row.proto === "unix");
    }
    if (flags.has("-l")) rows = rows.filter(row => row.state === "LISTEN" || row.state === "UNCONN");
    else if (!flags.has("-a")) rows = rows.filter(row => row.state === "ESTAB");
    if (flags.has("-4")) rows = rows.filter(row => !row.local.includes("::"));
    if (flags.has("-6")) rows = rows.filter(row => row.local.includes("::"));
    if (flags.has("-s")) return ok(["Socket summary (SIMULATION)", `TCP: ${sockets.filter(row => row.proto === "tcp").length}`, `UDP: ${sockets.filter(row => row.proto === "udp").length}`, `UNIX: ${sockets.filter(row => row.proto === "unix").length}`, `Displayed with current filter: ${rows.length}`]);
    const lines = flags.has("-H") ? [] : ["Netid State  Recv-Q Send-Q Local Address:Port       Peer Address:Port"];
    rows.forEach(row => {
      const local = flags.has("-r") ? row.local.replace(":22", ":ssh").replace(":80", ":http").replace(":443", ":https") : row.local;
      const peer = flags.has("-r") ? row.peer.replace(":443", ":https") : row.peer;
      lines.push(`${row.proto.padEnd(5)} ${row.state.padEnd(6)} ${String(row.recv).padEnd(6)} ${String(row.send).padEnd(6)} ${local.padEnd(24)} ${peer}${flags.has("-p") ? ` users:(("${row.process}"))` : ""}${flags.has("-e") ? ` uid=1001 ino=${5200 + rows.indexOf(row)}` : ""}`);
      if (flags.has("-m")) lines.push(`      ${row.mem}`);
      if (flags.has("-o")) lines.push(`      ${row.timer || "timer:(off)"}`);
      if (flags.has("-i")) lines.push("      cubic wscale:7,7 rto:204 rtt:0.5/0.1 (sample metrics)");
    });
    if (command === "netstat" && flags.has("-c")) lines.push("Continuous refresh requested; one static frame only (no live polling).");
    if (command === "netstat" && flags.has("-e")) lines.push("Extended user / inode columns enabled (sample).");
    if (command === "netstat" && flags.has("-W")) lines.push("Wide output mode enabled (sample).");
    if (flags.has("-O")) lines.push("One-line output mode enabled (sample).");
    if (!rows.length) lines.push("(no sockets match the selected filters)");
    lines.push(`# ${command} ${getOptionSummary(parsed)} · 가상 소켓 목록`);
    return ok(lines);
  }
  if (command === "ping") {
    const target = args[0] || LAB_HOST;
    if (![LAB_HOST, "local", "localhost"].includes(target)) return fail([`범위 밖 대상은 허용되지 않습니다: ${target}`, "이 명령은 training-target.local의 가상 데이터만 지원합니다."]);
    const count = Math.max(1, Math.min(10, Number(options["-c"] || 4)));
    const size = Number(options["-s"] || 56);
    const interval = options["-i"] || "1";
    const family = flags.has("-6") ? "IPv6" : "IPv4";
    const address = flags.has("-6") ? "2001:db8::10" : LAB_IP;
    const displayHost = flags.has("-n") ? address : `${target} (${address})`;
    const packets = Array.from({ length: count }, (_, i) => `64 bytes from ${address}: icmp_seq=${i + 1} ttl=64 time=${(1 + (i % 4) * 0.1).toFixed(1)} ms`);
    const summary = `--- ${displayHost} ping statistics ---\n${count} packets transmitted, ${count} received, 0% packet loss`;
    const lines = [`PING ${displayHost} (${family}, ${size} data bytes) (SIMULATION)`];
    if (!flags.has("-q")) lines.push(...(flags.has("-D") ? packets.map((line, i) => `[${1732950000 + i}] ${line}`) : packets));
    if (flags.has("-O")) lines.push("No outstanding unanswered echo replies in this sample.");
    lines.push(summary, `interval=${interval}s · timeout=${options["-W"] || "default"}s · total timeout=${options["-w"] || "default"}s`);
    if (flags.has("-v")) lines.push(`Verbose: family=${family} · count=${count} · payload=${size} bytes`);
    if (flags.has("-q")) lines.push("Quiet mode: per-packet lines omitted.");
    return ok(lines);
  }
  if (command === "traceroute") {
    const target = args[0] || LAB_HOST;
    if (![LAB_HOST, "local", "localhost"].includes(target)) return fail([`범위 밖 대상은 허용되지 않습니다: ${target}`]);
    const maxHops = Math.max(1, Math.min(5, Number(options["-m"] || 3)));
    const probes = Math.max(1, Math.min(3, Number(options["-q"] || 1)));
    const ipv6 = flags.has("-6");
    const hops = ipv6 ? ["2001:db8:1::1", "2001:db8:2::1", "2001:db8::10", "2001:db8:3::1", "2001:db8:4::1"] : ["192.0.2.1", "198.51.100.1", LAB_IP, "198.51.100.2", "192.0.2.20"];
    const protocol = flags.has("-I") ? "ICMP" : flags.has("-T") ? "TCP" : flags.has("-U") ? "UDP" : "UDP default";
    const portText = options["-p"] ? ` · destination port: ${options["-p"]}` : "";
    const lines = [`traceroute to ${target}, ${maxHops} hops max (SIMULATION)`, `Method: ${protocol} · family: ${ipv6 ? "IPv6" : "IPv4"} · probes per hop: ${probes} · wait: ${options["-w"] || "5"}s${portText}`, ...hops.slice(0, maxHops).map((hop, index) => `${String(index + 1).padStart(2)}  ${flags.has("-n") ? hop : `${hop} (sample)`}  ${(1.2 + index * 1.6).toFixed(1)} ms${probes > 1 ? Array.from({length: probes-1},(_,i)=>`  ${(1.4 + index * 1.5 + i*0.2).toFixed(1)} ms`).join("") : ""}`), "No route probes were sent."];
    return ok(lines);
  }
  if (command === "dig") {
    let name = options["-q"] || args.find(a => !/^(A|AAAA|MX|NS|TXT|CNAME)$/i.test(a)) || LAB_HOST;
    let type = String(options["-t"] || args.find(a => /^(A|AAAA|MX|NS|TXT|CNAME)$/i.test(a)) || "A").toUpperCase();
    if (flags.has("-x")) { type = "PTR"; name = "10.2.0.192.in-addr.arpa"; }
    const answer = type === "AAAA" ? "2001:db8::10" : type === "MX" ? "10 mail.training-target.local." : type === "NS" ? "ns1.training-target.local." : type === "TXT" ? '"v=spf1 -all"' : type === "CNAME" ? "app.training-target.local." : type === "PTR" ? "training-target.local." : LAB_IP;
    const server = options["-p"] ? `192.0.2.53#${options["-p"]}` : "192.0.2.53#53";
    if (flags.has("+short")) return ok([answer, `# ${type} · short output · server ${server} · SAMPLE`]);
    const lines = [`; <<>> DiG HACKHUB SIMULATION <<>> ${name} ${type}`, `;; SERVER: ${server}`, flags.has("+tcp") ? ";; transport: TCP (sample annotation)" : ";; transport: UDP (sample annotation)"];
    if (flags.has("+dnssec")) lines.push(";; flags: qr rd ra ad; DNSSEC sample annotation");
    if (!flags.has("+noall") || flags.has("+answer")) lines.push(";; ANSWER SECTION:", `${name}. 300 IN ${type} ${answer}`);
    if (!flags.has("+noall")) lines.push(";; Query time: 1 msec (sample)", ";; no real DNS query was sent");
    if (flags.has("+trace")) lines.push(";; TRACE: root → reserved TLD → training zone (static fixture)");
    if (flags.has("-4")) lines.push("Address family: IPv4");
    if (flags.has("-6")) lines.push("Address family: IPv6");
    return ok(lines);
  }
  if (command === "curl") {
    const isHead = flags.has("-I") || flags.has("--head");
    const includeHeaders = isHead || flags.has("-i") || flags.has("--include");
    const method = String(options["-X"] || options["--request"] || (isHead ? "HEAD" : "GET")).toUpperCase();
    if (!["GET", "HEAD"].includes(method)) return fail(["이 학습 환경은 GET/HEAD 응답만 보여줍니다. 실제 요청·데이터 전송은 수행하지 않습니다."]);
    const url = args.find(a => /^https?:\/\//i.test(a)) || `https://${LAB_HOST}`;
    const responseHeaders = ["HTTP/1.1 200 OK", "Server: nginx (sample)", "Content-Type: text/html; charset=utf-8", "X-Content-Type-Options: nosniff", "X-Frame-Options: MISSING", "Content-Security-Policy: MISSING", "Strict-Transport-Security: MISSING"];
    const lines = [];
    if (flags.has("-v")) lines.push(`* SIMULATION: ${method} ${url}`, `> User-Agent: ${options["-A"] || options["--user-agent"] || "curl/HACKHUB"}`, ...((options["-H"] || options["--header"]) ? [`> ${options["-H"] || options["--header"]}`] : []), `> connect-timeout: ${options["--connect-timeout"] || "default"}s`, `> max-time: ${options["--max-time"] || "default"}s`, "* No connection was opened.");
    if (includeHeaders) lines.push(...responseHeaders);
    if (method !== "HEAD") lines.push("", "<html><body>HACKHUB training sample</body></html>");
    if (flags.has("-L")) lines.push(`Redirect handling: fixture contains no redirect · max redirects=${options["--max-redirs"] || "default"}`);
    if (flags.has("-G")) lines.push("GET query mode: URL parameters would be encoded in the query string; no request was sent.");
    if (flags.has("-S") && flags.has("-s")) lines.push("Show-error mode: transfer errors would remain visible even in silent mode.");
    if (options["--connect-timeout"] || options["--max-time"] || options["--max-redirs"]) lines.push(`Request limits: connect=${options["--connect-timeout"] || "default"}s · total=${options["--max-time"] || "default"}s · redirects=${options["--max-redirs"] || "default"}`);
    if (!flags.has("-s")) lines.push(`Transfer summary: method=${method} · response=200 · timeout=${options["--max-time"] || "default"}s`);
    lines.push("[SIMULATION] No HTTP request was sent.");
    return ok(lines);
  }
  if (command === "journalctl") {
    let rows = [
      { text: "Nov 30 09:12:10 app sshd[412]: authentication failure", level: "warning", unit: "sshd", kernel: false },
      { text: "Nov 30 09:12:14 app nginx[522]: upstream timeout", level: "warning", unit: "nginx", kernel: false },
      { text: "Nov 30 09:13:02 app kernel: service warning", level: "warning", unit: "kernel", kernel: true },
      { text: "Nov 30 09:15:21 app systemd[1]: legacy-sync.service state changed", level: "notice", unit: "systemd", kernel: false },
      { text: "Nov 30 09:18:10 app sshd[412]: Accepted publickey for analyst", level: "info", unit: "sshd", kernel: false }
    ];
    const priority = String(options["-p"] || "warning").toLowerCase();
    const levels = { emerg: 0, alert: 1, crit: 2, err: 3, warning: 4, notice: 5, info: 6, debug: 7 };
    if (levels[priority] === undefined) return fail([`알 수 없는 priority: ${priority}`, "가능한 값: emerg, alert, crit, err, warning, notice, info, debug"]);
    rows = rows.filter(row => levels[row.level] <= levels[priority]);
    if (options["-u"]) rows = rows.filter(row => row.unit === String(options["-u"]).replace(/\.service$/, ""));
    if (flags.has("-k")) rows = rows.filter(row => row.kernel);
    if (options["--since"]) {
      const since = String(options["--since"]).toLowerCase();
      if (since.includes("09:14")) rows = rows.filter(row => row.text.includes("09:14") || row.text.includes("09:15") || row.text.includes("09:18"));
      else if (since.includes("09:16")) rows = rows.filter(row => row.text.includes("09:16") || row.text.includes("09:18"));
      else if (since.includes("1 hour")) rows = rows.filter(row => !row.text.includes("09:12"));
    }
    if (options["--until"]) {
      const until = String(options["--until"]);
      if (until.includes("09:16")) rows = rows.filter(row => !row.text.includes("09:18"));
    }
    if (flags.has("--list-boots")) return ok(["IDX BOOT ID                          FIRST ENTRY                  LAST ENTRY", " 0  TRAINING-BOOT-001                Nov 30 08:00                  Nov 30 09:30"]);
    if (flags.has("-b")) rows = rows.filter(row => !row.text.includes("09:18"));
    if (flags.has("-r")) rows.reverse();
    rows = rows.slice(0, Math.max(1, Math.min(100, Number(options["-n"] || rows.length))));
    const format = String(options["-o"] || "short");
    const formatted = rows.map(row => format === "json" ? JSON.stringify({ MESSAGE: row.text, PRIORITY: row.level, UNIT: row.unit }) : format === "cat" ? row.text.split(": ").slice(1).join(": ") : format === "verbose" ? `${row.text}\n    PRIORITY=${row.level} UNIT=${row.unit}` : row.text);
    if (format === "cat") return ok(rows.map(row => row.text.split(": ").slice(1).join(": ")));
    if (format === "json") return ok(formatted);
    return ok([`-- Logs (boot=${options["-b"] || "current"}, priority=${priority}, unit=${options["-u"] || "all"}, since=${options["--since"] || "all"}, until=${options["--until"] || "now"}, output=${format}) SAMPLE --`, ...formatted, ...(flags.has("--no-pager") ? ["Pager: disabled (--no-pager)"] : []), "[SIMULATION] System journal was not queried."]);
  }
  if (command === "grep") {
    const pathArg = args.find(value => value.startsWith("/")) || "/var/log/auth.log";
    const pattern = args.find(value => value !== pathArg) || "Failed password";
    const normalizedPath = normalizeVirtualPath(pathArg);
    let contents = virtualFileContents(normalizedPath);
    let sourcePrefix = "";
    if (contents === null && flags.has("-r") && VIRTUAL_DIRS[normalizedPath]) {
      const paths = Object.keys(VIRTUAL_FILES).filter(path => path.startsWith(normalizedPath.replace(/\/$/, "") + "/"));
      if (!paths.length) return fail([`grep: ${pathArg}: 검색할 가상 파일이 없습니다.`]);
      sourcePrefix = paths.map(path => `==> ${path} <==\n${VIRTUAL_FILES[path]}`).join("\n");
      contents = sourcePrefix;
    }
    if (contents === null) return fail([`grep: ${pathArg}: 가상 파일을 찾을 수 없습니다.`]);
    const sourceRows = contents.replace(/\n$/, "").split("\n");
    let matcher;
    try {
      const expression = flags.has("-F") ? escapeRegExp(pattern) : pattern;
      matcher = new RegExp(flags.has("-w") ? `\\b(?:${expression})\\b` : expression, `${flags.has("-i") ? "i" : ""}${flags.has("-E") ? "" : ""}`);
    } catch (error) { return fail([`grep: 정규식 오류: ${error.message}`]); }
    let indexes = sourceRows.map((row, index) => ({ row, index })).filter(item => matcher.test(item.row));
    if (flags.has("-v")) indexes = sourceRows.map((row, index) => ({ row, index })).filter(item => !matcher.test(item.row));
    if (flags.has("-c")) return ok([String(indexes.length)]);
    if (flags.has("-l")) return ok([indexes.length ? pathArg : "(no matching file)"]);
    const before = Number(options["-B"] || options["-C"] || 0);
    const after = Number(options["-A"] || options["-C"] || 0);
    const included = new Set();
    indexes.forEach(item => { for (let i = Math.max(0, item.index - before); i <= Math.min(sourceRows.length - 1, item.index + after); i++) included.add(i); });
    let output = [...included].sort((a,b)=>a-b).map(index => `${flags.has("-n") ? `${index+1}:` : ""}${sourceRows[index]}`);
    if (flags.has("-o")) output = indexes.map(item => item.row.match(new RegExp(escapeRegExp(pattern), flags.has("-i") ? "ig" : "g")) || []).flat();
    if (flags.has("--color") || flags.has("--colour")) output = output.map(line => `[MATCH] ${line}`);
    if (!output.length) output = ["(no matches)"];
    return ok([...output, `# grep pattern=${pattern} · flags=${getOptionSummary(parsed)} · context -${before}/+${after} · ${pathArg}`]);
  }
  if (command === "ufw") {
    const action=(args[0]||"status").toLowerCase(),sub=(args[1]||"").toLowerCase();
    if(["enable","disable","reset","allow","deny","reject","limit","delete","insert","route"].includes(action)||(action==="app"&&["update","default"].includes(sub)))
      return fail([`ufw ${action} ${sub}: 실제 방화벽·프로필 변경은 읽기 전용 실습에서 비활성화되어 있습니다.`,"조회 예시: ufw status verbose · ufw app list · ufw show added"]);
    if(action==="version"&&args.length===1)return ok(["ufw 0.36 (HACKHUB compatibility label; not an installed version)"]);
    if(action==="show"&&sub==="added"&&args.length===2)return ok(["Added user rules (SIMULATION):","ufw allow 80/tcp","ufw allow 443/tcp"]);
    if(action==="app"){
      const profiles={
        OpenSSH:{title:"OpenSSH",ports:"22/tcp",description:"Secure shell server profile (sample)"},
        "Nginx Full":{title:"Nginx Full",ports:"80,443/tcp",description:"HTTP and HTTPS web server profile (sample)"},
        "Nginx HTTP":{title:"Nginx HTTP",ports:"80/tcp",description:"HTTP web server profile (sample)"}
      };
      if(sub==="list"&&args.length===2)return ok(["Available applications:",...Object.keys(profiles).map(name=>`  ${name}`),"[SIMULATION] Static application profile catalogue."]);
      if(sub==="info"&&args.length===3){
        const profile=profiles[args[2]];
        if(!profile)return fail([`ufw app info: 알 수 없는 fixture profile '${args[2]}'`]);
        return ok([`Profile: ${profile.title}`,`Title: ${profile.title}`,`Ports: ${profile.ports}`,`Description: ${profile.description}`,"[SIMULATION] Profile metadata only; no firewall rule was changed."]);
      }
      return fail(["조회 전용 지원: ufw app list · ufw app info PROFILE","app update/default 등 프로필 변경 명령은 비활성화되어 있습니다."]);
    }
    if(action==="show"&&sub!=="added")return fail(["ufw show: 이 학습 프로필은 'show added'만 지원합니다."]);
    if(action!=="status"&&action!=="show")return fail(["조회 전용: ufw status [verbose|numbered], ufw app list, ufw app info PROFILE, ufw show added, ufw version"]);
    if(action==="status"&&!(["","verbose","numbered"].includes(sub)))return fail([`ufw status: 지원하지 않는 표시 형식 '${sub}'`]);
    if(action==="status"&&args.length>2)return fail(["ufw status: 이 학습 프로필은 표시 형식 하나만 받습니다."]);
    const lines=["Status: active (SIMULATION)","Logging: on (low)","Default: deny (incoming), allow (outgoing)","22/tcp ALLOW IN 192.0.2.0/24","80/tcp ALLOW IN Anywhere","443/tcp ALLOW IN Anywhere"];
    if(sub==="numbered")return ok(["Status: active (SIMULATION)","[ 1] 22/tcp ALLOW IN 192.0.2.0/24","[ 2] 80/tcp ALLOW IN Anywhere","[ 3] 443/tcp ALLOW IN Anywhere"]);
    if(sub==="verbose")lines.splice(2,0,"Default: deny (incoming), allow (outgoing), disabled (routed)","New profiles: skip");
    if(flags.has("--dry-run"))lines.unshift("[DRY RUN] 조회 결과만 표시합니다. 정책 변경은 실행하지 않습니다.");
    return ok(lines);
  }
  if (command === "iptables") {
    const hasList=flags.has("-L"),hasRules=flags.has("-S");
    if(hasList===hasRules)return fail(["iptables: 조회 형식을 하나 선택해야 합니다.","사용법: iptables -L [CHAIN] 또는 iptables -S [CHAIN] [-t filter|nat|mangle|raw]"]);
    const table=String(options["-t"]||"filter").toLowerCase();
    const tables={
      filter:{policies:{INPUT:"DROP",OUTPUT:"ACCEPT",FORWARD:"DROP"},rules:[
        {chain:"INPUT",rule:"ACCEPT tcp -- 0.0.0.0/0 0.0.0.0/0 tcp dpt:443",packets:1820,bytes:221000},
        {chain:"INPUT",rule:"ACCEPT tcp -- 0.0.0.0/0 0.0.0.0/0 tcp dpt:80",packets:940,bytes:107000},
        {chain:"OUTPUT",rule:"ACCEPT all -- 0.0.0.0/0 0.0.0.0/0",packets:1220,bytes:88000},
        {chain:"FORWARD",rule:"DROP all -- 0.0.0.0/0 0.0.0.0/0",packets:0,bytes:0}]},
      nat:{policies:{PREROUTING:"ACCEPT",INPUT:"ACCEPT",OUTPUT:"ACCEPT",POSTROUTING:"ACCEPT"},rules:[
        {chain:"PREROUTING",rule:"DNAT tcp -- 0.0.0.0/0 0.0.0.0/0 tcp dpt:80 to:192.0.2.10:8080",packets:42,bytes:2800},
        {chain:"POSTROUTING",rule:"SNAT all -- 192.0.2.25 0.0.0.0/0 to:192.0.2.1",packets:38,bytes:2400}]},
      mangle:{policies:{PREROUTING:"ACCEPT",INPUT:"ACCEPT",FORWARD:"ACCEPT",OUTPUT:"ACCEPT",POSTROUTING:"ACCEPT"},rules:[
        {chain:"PREROUTING",rule:"MARK tcp -- 0.0.0.0/0 0.0.0.0/0 tcp dpt:443 MARK set 0x10",packets:16,bytes:1200}]},
      raw:{policies:{PREROUTING:"ACCEPT",OUTPUT:"ACCEPT"},rules:[
        {chain:"PREROUTING",rule:"NOTRACK udp -- 0.0.0.0/0 0.0.0.0/0 udp dpt:53",packets:4,bytes:280}]}
    };
    const config=tables[table];
    if(!config)return fail([`iptables: 이 학습 프로필에서 지원하지 않는 table '${table}'. 지원: filter, nat, mangle, raw`]);
    const chain=args[0]||null;
    if(args.length>1)return fail(["iptables: 이 학습 프로필은 chain 인수 하나만 지원합니다."]);
    if(chain&&!Object.prototype.hasOwnProperty.call(config.policies,chain))return fail([`iptables: table '${table}'에 chain '${chain}'이 없습니다.`]);
    const rules=config.rules.filter(row=>!chain||row.chain===chain);
    if(hasRules){
      const chains=chain?[chain]:Object.keys(config.policies);
      return ok([`# table ${table} · rules format (SIMULATION)`,...chains.map(name=>`-P ${name} ${config.policies[name]}`),...rules.map(row=>`-A ${row.chain} ${row.rule}`),"[SIMULATION] Read-only synthetic rules; no kernel firewall was queried."]);
    }
    const lines=[],chains=chain?[chain]:Object.keys(config.policies);
    for(const name of chains){
      lines.push(`Chain ${name} (policy ${config.policies[name]})`,flags.has("--line-numbers")?"num  pkts bytes target     prot opt source               destination":"     pkts bytes target     prot opt source               destination");
      const chainRules=rules.filter(row=>row.chain===name);
      chainRules.forEach((row,index)=>{
        const [target,...rest]=row.rule.split(" ");
        const count=flags.has("-x")?String(row.packets):row.packets.toLocaleString("en-US");
        const bytes=flags.has("-x")?String(row.bytes):row.bytes.toLocaleString("en-US");
        lines.push(`${flags.has("--line-numbers")?String(index+1).padStart(4):"    "} ${flags.has("-v")?count.padStart(8):"       "} ${flags.has("-v")?bytes.padStart(8):"       "} ${target.padEnd(10)} ${rest.join(" ")}`);
      });
      if(!chainRules.length)lines.push("(no rules)");
    }
    lines.push(`[SIMULATION] table=${table} · read-only output · numeric=${flags.has("-n")?"yes":"no"}`);
    return ok(lines);
  }
  if (command === "systemctl") {
    const action = args[0] || "--failed";
    const service = args.find(item => item.endsWith(".service")) || args[1] || null;
    if (["start", "stop", "restart", "reload", "enable", "disable", "mask", "unmask", "kill", "reboot", "poweroff"].includes(action)) return fail([`systemctl ${action}: 서비스 변경·시스템 제어는 비활성화되어 있습니다.`, "조회 예시: systemctl --failed · systemctl status nginx · systemctl is-active nginx"]);
    if (action === "is-active" || action === "is-failed") {
      const active = service && /nginx|sshd/.test(service) ? "active" : "failed";
      return ok([action === "is-active" ? active : (active === "failed" ? "failed" : "inactive")]);
    }
    const units = [
      { name: "nginx.service", load: "loaded", active: "active", sub: "running", desc: "Web server (sample)" },
      { name: "sshd.service", load: "loaded", active: "active", sub: "running", desc: "Secure shell service (sample)" },
      { name: "legacy-sync.service", load: "loaded", active: "failed", sub: "failed", desc: "Legacy sync worker (sample)" },
      { name: "demo.timer", load: "loaded", active: "inactive", sub: "dead", desc: "Training timer (sample)" }
    ];
    let rows = units;
    if (options["--state"]) rows = rows.filter(unit => unit.active === options["--state"]);
    else if (!flags.has("--all") && action === "--failed") rows = rows.filter(unit => unit.active === "failed");
    else if (!flags.has("--all") && action !== "status" && action !== "show") rows = rows.filter(unit => unit.active === "active" || unit.active === "failed");
    if (options["--type"] === "timer") rows = rows.filter(unit => unit.name.endsWith(".timer"));
    else if (options["--type"] === "service") rows = rows.filter(unit => unit.name.endsWith(".service"));
    if (service && !["status", "list-units", "list-unit-files", "show"].includes(action)) rows = rows.filter(unit => unit.name.startsWith(service.replace(/\.service$/, "")));
    if (action === "status") {
      const unit = units.find(item => item.name.startsWith(String(service || "nginx").replace(/\.service$/, "")));
      if (!unit) return fail([`Unit ${service} could not be found.`]);
      return ok([`● ${unit.name} - ${unit.desc}`, `Loaded: ${unit.load}`, `Active: ${unit.active} (${unit.sub})`, "[SIMULATION] status only; no service state was changed."]);
    }
    if (action === "show") return ok([`Id=${service || "nginx.service"}`, "LoadState=loaded", "ActiveState=active", "SubState=running", "[SIMULATION]"]);
    if (action === "list-unit-files") return ok(["UNIT FILE              STATE", "nginx.service          enabled", "sshd.service            enabled", "legacy-sync.service     disabled"]);
    return ok([`UNIT                  LOAD   ACTIVE   SUB      DESCRIPTION${flags.has("--full") ? " (full names)" : ""}`, ...rows.map(unit => `${unit.name.padEnd(21)} ${unit.load.padEnd(6)} ${unit.active.padEnd(8)} ${unit.sub.padEnd(8)} ${flags.has("--plain") ? unit.name : unit.desc}`), `Display: all=${flags.has("--all")} · pager=${flags.has("--no-pager") ? "off" : "default"}`, rows.length ? "[SIMULATION] filtered unit list" : "(no matching units)"]);
  }
  if (command === "last") {
    let rows = ["labuser  tty1  192.0.2.25  Mon Nov 30 09:18 still logged in (sample)", "analyst  pts/0 192.0.2.30  Mon Nov 30 08:55 - 09:10 (sample)", "reboot   system boot  6.8.0-hackhub Mon Nov 30 08:00 (sample)"];
    rows = rows.slice(0, Math.max(1, Math.min(20, Number(options["-n"] || 10))));
    if (flags.has("-x")) rows.push("shutdown system down Mon Nov 30 07:58 (sample)");
    if (flags.has("-a")) rows = rows.map(row => `${row} · host address shown`);
    if (flags.has("-w")) rows = rows.map(row => row.replace("Mon Nov 30", "Mon November 30"));
    if (flags.has("-F")) rows = rows.map(row => `${row} · full-field sample`);
    return ok(rows);
  }
  if (command === "who") {
    if (flags.has("-b")) return ok(["system boot 2026-11-30 08:00"]);
    if (flags.has("-r")) return ok(["run-level 5 2026-11-30 08:00"]);
    const users = [{ name: "labuser", tty: "tty1", time: "2026-11-30 09:18", host: "192.0.2.25", idle: "." }, { name: "analyst", tty: "pts/0", time: "2026-11-30 08:55", host: "192.0.2.30", idle: "00:03" }];
    if (flags.has("-m")) return ok([`${users[1].name} ${users[1].tty} ${users[1].time} (${users[1].host})`]);
    if (flags.has("-q")) return ok([users.map(user => user.name).join(" "), `# users=${users.length}`]);
    let rows = users.map(user => `${user.name} ${user.tty} ${user.time} (${user.host})${flags.has("-u") ? ` idle=${user.idle}` : ""}${flags.has("-T") ? " +" : ""}`);
    if (flags.has("-d") || flags.has("-a")) rows.push("(dead process) tty7 2026-11-30 08:00 · sample");
    if (flags.has("-a")) rows.push("system boot 2026-11-30 08:00 · runlevel 5");
    if (flags.has("-H")) rows.unshift("NAME     LINE   TIME                 HOST");
    return ok(rows);
  }
  if (command === "fail2ban-client") {
    const action = args[0] || "status";
    if (action === "ping" && args.length === 1) return ok(["Server replied: pong (SIMULATION)", "[SIMULATION] No Fail2Ban socket was contacted."]);
    if (action === "version" && args.length === 1) return ok(["Fail2Ban v1.0 (HACKHUB compatibility label)", "[SIMULATION] This is not an installed Fail2Ban version."]);
    if (action !== "status" || args.length > 2) return fail(["읽기 전용 지원: fail2ban-client status [sshd|nginx-auth] · ping · version", "banip/unbanip/set/reload/start/stop 등 상태 변경 작업은 비활성화되어 있습니다."]);
    const jail = args[1] || "sshd";
    const jails = {
      sshd: { failed: 3, total: 12, banned: 1, ips: "198.51.100.23" },
      "nginx-auth": { failed: 1, total: 5, banned: 0, ips: "(none)" }
    };
    if (!jails[jail]) return fail([`fail2ban-client: 알 수 없는 훈련 jail '${jail}'. 허용: sshd, nginx-auth`]);
    const item = jails[jail];
    return ok([`Status: ${jail} (SIMULATION)`, `Currently failed: ${item.failed}`, `Total failed: ${item.total}`, `Currently banned: ${item.banned}`, `Banned IP list: ${item.ips} (documentation-range fixture)`, "[SIMULATION] No Fail2Ban socket or firewall was queried."]);
  }
  if (command === "ps") {
    let rows = [
      { user: "root", pid: 1, cpu: 0.0, mem: 0.4, tty: "?", stat: "Ss", command: "systemd" },
      { user: "www-data", pid: 522, cpu: 0.2, mem: 1.8, tty: "?", stat: "S", command: "nginx: worker" },
      { user: "app", pid: 610, cpu: 0.5, mem: 2.1, tty: "?", stat: "S", command: "app-server" },
      { user: "analyst", pid: 801, cpu: 0.0, mem: 0.1, tty: "pts/0", stat: "R+", command: "bash (virtual)" }
    ];
    const bsdMode = args.some(value => /^[aux]+$/i.test(value) && value.length > 1);
    const showAll = flags.has("-e") || flags.has("-A") || bsdMode;
    const includeAnyTty = flags.has("-a") || bsdMode;
    const includeNoTty = flags.has("-x") || bsdMode || showAll;
    if (!showAll && !includeAnyTty && !includeNoTty) rows = rows.filter(row => row.tty === "pts/0");
    else if (!showAll && includeAnyTty && !includeNoTty) rows = rows.filter(row => row.tty !== "?");
    else if (!showAll && !includeAnyTty && includeNoTty) rows = rows.filter(row => row.tty === "?" || row.tty === "pts/0");
    if (options["-p"]) rows = rows.filter(row => String(row.pid) === String(options["-p"]));
    if (options["-u"]) rows = rows.filter(row => row.user === options["-u"]);
    if (flags.has("-r")) rows = rows.filter(row => row.stat.includes("R"));
    const sort = options["--sort"];
    if (sort === "pid") rows.sort((a,b)=>a.pid-b.pid);
    if (sort === "%cpu") rows.sort((a,b)=>b.cpu-a.cpu);
    if (sort === "%mem") rows.sort((a,b)=>b.mem-a.mem);
    const columns = String(options["-o"] || (flags.has("-f") ? "user,pid,tty,stat,comm" : "user,pid,%cpu,%mem,comm")).split(",");
    const labels = { user:"USER", pid:"PID", tty:"TTY", stat:"STAT", comm:"COMMAND", "%cpu":"%CPU", "%mem":"%MEM" };
    const header = columns.map(col => (labels[col] || col).padEnd(12)).join("");
    const output = rows.map(row => columns.map(col => String(col === "comm" ? row.command : row[col] ?? "?").padEnd(12)).join(""));
    return ok([header, ...output, `Selection: ${showAll ? "all processes" : includeAnyTty ? "terminal-attached processes" : includeNoTty ? "processes incl. no-TTY" : "current terminal"}${bsdMode ? " · BSD aux format" : ""}`, rows.length ? `# ${rows.length} process(es) in virtual process table` : "(no matching processes)"]);
  }
  if (command === "lsof") {
    const rows = [
      { command: "nginx", pid: 522, user: "www-data", type: "IPv4", proto: "TCP", name: "*:443 (LISTEN)" },
      { command: "nginx", pid: 522, user: "www-data", type: "IPv4", proto: "TCP", name: "*:80 (LISTEN)" },
      { command: "sshd", pid: 412, user: "root", type: "IPv4", proto: "TCP", name: "*:22 (LISTEN)" },
      { command: "dns-cache", pid: 205, user: "system", type: "IPv4", proto: "UDP", name: "127.0.0.1:53" }
    ];
    let selected = rows;
    const selector = parsed.values["-i"];
    if (typeof selector === "string") {
      if (/UDP/i.test(selector)) selected = selected.filter(row => row.proto === "UDP");
      else if (/TCP/i.test(selector)) selected = selected.filter(row => row.proto === "TCP");
      const port = /:(\d+)/.exec(selector);
      if (port) selected = selected.filter(row => row.name.includes(`:${port[1]}`));
    }
    if (options["-p"]) selected = selected.filter(row => String(row.pid) === String(options["-p"]));
    if (options["-u"]) selected = selected.filter(row => row.user === options["-u"]);
    if (options["-c"]) selected = selected.filter(row => row.command === options["-c"]);
    if (flags.has("-t")) return ok(selected.map(row => String(row.pid)));
    const lines = ["COMMAND   PID USER      TYPE  PROTO NAME"];
    selected.forEach(row => lines.push(`${row.command.padEnd(9)} ${String(row.pid).padEnd(3)} ${row.user.padEnd(9)} ${row.type.padEnd(5)} ${row.proto.padEnd(5)} ${row.name}`));
    if (!selected.length) lines.push("(no matching entries)");
    lines.push(`# lsof ${getOptionSummary(parsed)} · 가상 소켓 사용 프로세스`);
    return ok(lines);
  }
  if (command === "df") {
    if (flags.has("-i")) return ok(["Filesystem       Inodes  IUsed  IFree IUse% Mounted on", "/dev/vda1        262144  48210 213934   19% /", "tmpfs            131072    220 130852    1% /run"]);
    const unit = flags.has("-m") ? "M" : flags.has("-k") ? "K" : flags.has("-H") ? "GB" : flags.has("-h") ? "G" : "blocks";
    const type = flags.has("-T") ? " ext4" : "";
    const rows = [
      ["/dev/vda1", "40", "18", "20", "48%", "/"],
      ["tmpfs", "2.0", "0.01", "1.99", "1%", "/run"]
    ];
    return ok([`Filesystem${type ? "      Type" : ""}      Size Used Avail Use% Mounted on`, ...rows.map(row => `${row[0]}${type ? "          ext4" : ""} ${row[1]}${unit} ${row[2]}${unit} ${row[3]}${unit} ${row[4]} ${row[5]}`), `Units: ${unit} · POSIX format: ${flags.has("-P") ? "on" : "off"}`]);
  }
  if (command === "free") {
    const mode = flags.has("-b") ? "B" : flags.has("-m") ? "MiB" : flags.has("-g") ? "GiB" : "KiB";
    const scale = flags.has("-b") ? 1024*1024*1024 : flags.has("-m") ? 1024 : flags.has("-g") ? 1 : 1024*1024;
    const fmt = value => String(Math.round(value*scale*100)/100);
    const lines = [`              total        used        free      shared  buff/cache   available (${mode})`, `Mem:        ${fmt(8)}       ${fmt(3.1)}       ${fmt(2.9)}       ${fmt(0.2)}       ${fmt(2.0)}       ${fmt(4.2)}`, `Swap:       ${fmt(2)}       ${fmt(0)}       ${fmt(2)}`];
    if (flags.has("-l")) lines.push(`Low:        ${fmt(0.5)}       ${fmt(0.1)}       ${fmt(0.4)}`);
    if (flags.has("-t")) lines.push(`Total:      ${fmt(10)}       ${fmt(3.1)}       ${fmt(4.9)}`);
    if (flags.has("-w")) lines.push("Wide format: buffers and cache are shown as separate columns (sample).");
    return ok(lines);
  }
  if (command === "uptime") {
    if (flags.has("-s")) return ok(["2026-11-18 06:16:00"]);
    if (flags.has("-p")) return ok(["up 12 days, 3 hours, 14 minutes"]);
    return ok(["09:30:00 up 12 days, 3:14, 2 users, load average: 0.08, 0.12, 0.10 (SIMULATION)"]);
  }
  if (command === "whois") {
    const domain = args.find(item => !item.startsWith("-")) || LAB_HOST;
    const core = [`Domain Name: ${domain}`, "Registrar: TRAINING REGISTRY (SAMPLE)", "Created: 2024-01-01 (sample)", "Updated: 2026-01-01 (sample)", "Status: reserved training record", "Name Server: ns1.training-target.local"];
    if (flags.has("-I")) return ok(core.slice(0, 3));
    if (flags.has("-v") || options["-h"] || options["-p"]) core.push(`WHOIS server: ${options["-h"] || "whois.iana.org"}:${options["-p"] || "43"}`, "Referral: none (fixture)");
    if (flags.has("-H")) core.push("Copyright notice suppressed by -H (sample).");
    return ok([...core, "# WHOIS fixture; no registry server was contacted."]);
  }
  if (command === "host" || command === "nslookup") {
    const name = args.find(item => !item.startsWith("-")) || LAB_HOST;
    const type = options["-t"] || options["-type"] || (args.includes("-type=AAAA") ? "AAAA" : "A");
    const addr = String(type).toUpperCase() === "AAAA" || flags.has("-6") ? "2001:db8::10" : LAB_IP;
    if (flags.has("-4") && flags.has("-6")) return fail(["IPv4(-4)와 IPv6(-6)은 동시에 사용할 수 없습니다."]);
    const verbose = flags.has("-a") || flags.has("-debug") || flags.has("-d") || flags.has("-v");
    const port = options["-port"] || "53";
    const timeout = options["-timeout"] || options["-W"] || "default";
    const retries = options["-retry"] || options["-R"] || "default";
    const transport = flags.has("-vc") ? "TCP" : "UDP";
    const recursion = (flags.has("-norecurse") || (command === "host" && flags.has("-r"))) ? "disabled" : flags.has("-recurse") ? "enabled" : "default";
    const rows = [`Name: ${name}`, `Type: ${type}`, `Address: ${addr}`, `DNS server: ${port} (sample)`, `Transport: ${transport}`, `Recursion: ${recursion}`, `Timeout: ${timeout}s · retries: ${retries}`];
    if (verbose) rows.push("Authoritative: no (sample)", "Query details: static fixture only");
    return ok([...rows, "DNS response: SAMPLE DATA", "# 실제 DNS 서버에 질의하지 않았습니다."]);
  }
  if (command === "fingerprint") {
    const host = args.find(item => !item.startsWith("-")) || LAB_HOST;
    if (flags.has("--summary")) return ok([`[FINGERPRINT SUMMARY] ${host}`, "Web: nginx · TLS: enabled · framework: undisclosed"]);
    const lines = [`[FINGERPRINT] ${host} (SAMPLE)`];
    if (!flags.size || flags.has("--headers")) lines.push("Server header: nginx (sample)", "Framework header: not disclosed", "X-Powered-By: absent");
    if (!flags.size || flags.has("--tls")) lines.push("TLS: 1.2 / 1.3 enabled · certificate fixture present");
    lines.push("No remote fingerprinting request was sent.");
    return ok(lines);
  }
  if (command === "webobserve") {
    if (flags.has("--summary")) return ok(["[WEB OBSERVATION SUMMARY] Status fixture: 200 · CSP missing · cookies Secure/HttpOnly"]);
    const lines = ["[HTTP OBSERVATION] SIMULATION", "Status: 200 OK"];
    if (!flags.size || flags.has("--headers")) lines.push("Server: nginx (sample)", "X-Frame-Options: MISSING", "Content-Security-Policy: MISSING", "X-Content-Type-Options: nosniff");
    if (flags.has("--tls")) lines.push("TLS: 1.2 / 1.3 enabled · HSTS missing (fixture)");
    if (flags.has("--cookies")) lines.push("Set-Cookie: session=REDACTED; Secure; HttpOnly; SameSite=Lax");
    return ok([...lines, "No HTTP request was sent."]);
  }
  if (command === "auth-audit") {
    let events = [
      { time: "09:12", result: "failed", user: "test-user", source: "test-client" },
      { time: "09:13", result: "failed", user: "test-user", source: "test-client" },
      { time: "09:15", result: "success", user: "analyst", source: "lab-client", mfa: "MFA" },
      { time: "09:18", result: "success", user: "admin-test", source: "lab-client", mfa: "MFA missing" }
    ];
    if (options["--source"]) events = events.filter(event => event.source === options["--source"]);
    if (options["--since"] === "1h") events = events.filter(event => event.time >= "08:30");
    else if (![undefined, "24h", "7d"].includes(options["--since"])) return fail(["auth-audit --since는 1h, 24h, 7d 중 하나여야 합니다."]);
    if (flags.has("--failed")) events = events.filter(event => event.result === "failed");
    if (flags.has("--summary")) {
      const failed = events.filter(event => event.result === "failed").length;
      const successful = events.filter(event => event.result === "success").length;
      return ok([`Successful sign-ins in selected events: ${successful}`, `Failed sign-ins in selected events: ${failed}`, `MFA gaps: ${events.filter(event => event.mfa === "MFA missing").length}`, `Window: ${options["--since"] || "all fixture events"} · Source: ${options["--source"] || "all"}`]);
    }
    return ok(["[AUTH AUDIT] SAMPLE EVENTS", `Window: ${options["--since"] || "all fixture events"} · Source: ${options["--source"] || "all"}`, ...events.map(event => `${event.time} ${event.result} · ${event.user} · ${event.source}${event.mfa ? ` · ${event.mfa}` : ""}`), "Credentials and password contents are never collected."]);
  }
  if (command === "mail-inspect") {
    const file = args.find(item => !item.startsWith("-")) || "sample.eml";
    const lines = [`[MAIL INSPECTION] ${file} (SYNTHETIC SAMPLE)`];
    if (!flags.size || flags.has("--headers")) lines.push("Display name and sender domain do not match", "Reply-To differs from From (sample)");
    if (!flags.size || flags.has("--links")) lines.push("Displayed link text differs from sample destination", "Link destination uses a lookalike training domain");
    if (flags.has("--summary")) return ok(["Risk indicators: sender mismatch · urgent wording · lookalike link"]);
    return ok([...lines, "Recommendation: report and quarantine for review; no link was opened."]);
  }
  if (command === "ioc-check") {
    const type = options["--type"] || "all";
    const rows = ["198.51.100.23 MATCH suspicious-source (documentation IP)", "203.0.113.77 MATCH test-indicator (documentation IP)", "legacy-sync.service MATCH unapproved-service-metadata"];
    const filtered = type === "ip" ? rows.slice(0,2) : type === "domain" ? [] : type === "hash" ? rows.slice(2) : rows;
    return ok([`[IOC CHECK] DATASET=${options["--dataset"] || "training"} TYPE=${type}`, ...(flags.has("--summary") ? [`Matches: ${filtered.length}`] : filtered), "0 live feeds queried · 0 network requests sent"]);
  }
  if (command === "timeline") {
    const allowedPeriods = ["1h", "24h", "7d"];
    const allowedSources = ["auth", "web", "system", "network"];
    if (options["--last"] && !allowedPeriods.includes(options["--last"])) return fail(["timeline --last는 1h, 24h, 7d 중 하나여야 합니다."]);
    if (options["--source"] && !allowedSources.includes(options["--source"])) return fail(["timeline --source는 auth, web, system, network 중 하나여야 합니다."]);
    if (options["--format"] && !["text", "json"].includes(options["--format"])) return fail(["timeline --format은 text 또는 json이어야 합니다."]);
    const events = [
      { time: "2026-11-27 14:00:00", source: "system", text: "older service inventory review" },
      { time: "2026-11-29 21:05:00", source: "auth", text: "previous-day authentication review" },
      { time: "2026-11-30 08:10:00", source: "web", text: "early web configuration observation" },
      { time: "2026-11-30 09:12:10", source: "auth", text: "authentication failures observed" },
      { time: "2026-11-30 09:14:03", source: "web", text: "unusual web requests flagged" },
      { time: "2026-11-30 09:16:20", source: "system", text: "unapproved service metadata observed" },
      { time: "2026-11-30 09:19:01", source: "network", text: "periodic outbound indicator logged" },
      { time: "2026-11-30 09:21:14", source: "system", text: "integrity baseline mismatch recorded" },
      { time: "2026-11-30 09:23:45", source: "auth", text: "analyst review created" }
    ];
    const period = options["--last"] || "24h";
    const cutoff = period === "1h" ? "2026-11-30 08:30:00" : period === "24h" ? "2026-11-29 09:30:00" : "2026-11-23 09:30:00";
    let selected = events.filter(event => event.time >= cutoff);
    if (options["--source"]) selected = selected.filter(event => event.source === options["--source"]);
    if (options["--format"] === "json") return ok([JSON.stringify(selected, null, 2)]);
    return ok([`[EVENT TIMELINE] last=${period} source=${options["--source"] || "all"} (SAMPLE)`, ...selected.map(event => `${event.time} [${event.source}] ${event.text}`), `Displayed: ${selected.length}`]);
  }
  if (command === "event-view") {
    const allowedSeverity = ["low", "medium", "high"];
    if (options["--severity"] && !allowedSeverity.includes(options["--severity"])) return fail(["event-view --severity는 low, medium, high 중 하나여야 합니다."]);
    const limit = options["--limit"] === undefined ? 20 : Number(options["--limit"]);
    if (!Number.isInteger(limit) || limit < 1 || limit > 50) return fail(["event-view --limit은 1~50 정수여야 합니다."]);
    let rows = [
      { time: "09:12", text: "authentication failures", severity: "medium" },
      { time: "09:14", text: "unusual web request pattern", severity: "high" },
      { time: "09:16", text: "unapproved service metadata", severity: "high" },
      { time: "09:19", text: "periodic outbound event", severity: "high" },
      { time: "09:23", text: "analyst review", severity: "low" }
    ];
    if (options["--severity"]) rows = rows.filter(row => row.severity === options["--severity"]);
    if (flags.has("--recent")) rows = rows.filter(row => row.time >= "09:14");
    rows = rows.slice(0, limit);
    return ok(["[RECENT EVENTS] SIMULATION", ...rows.map(row => `${row.time} ${row.severity.toUpperCase()} ${row.text}`), `Displayed: ${rows.length} / limit ${limit}`]);
  }
  if (command === "log-correlate") {
    const allowedWindows = ["15m", "1h", "24h"];
    const allowedSources = ["auth", "web", "system", "network"];
    const window = options["--window"] || "1h";
    const source = options["--source"] || "all";
    if (!allowedWindows.includes(window)) return fail(["log-correlate --window은 15m, 1h, 24h 중 하나여야 합니다."]);
    if (source !== "all" && !allowedSources.includes(source)) return fail(["log-correlate --source는 auth, web, system, network 중 하나여야 합니다."]);
    const chain = [
      { time: "08:10", source: "auth", text: "earlier authentication review" },
      { time: "09:12", source: "auth", text: "authentication anomaly" },
      { time: "09:14", source: "web", text: "unusual web event" },
      { time: "09:16", source: "system", text: "role/service metadata change" },
      { time: "09:19", source: "network", text: "periodic outbound indicator" },
      { time: "09:21", source: "system", text: "integrity baseline mismatch" }
    ];
    const cutoff = window === "15m" ? "09:15" : window === "1h" ? "08:30" : "00:00";
    const selected = chain.filter(event => event.time >= cutoff && (source === "all" || event.source === source));
    state.intrusion.logsCorrelated = true;
    if (flags.has("--summary")) return ok([`Correlation summary: ${selected.length} event(s) in ${window}`, `Source filter: ${source}`, "No live telemetry or network source was queried."]);
    return ok(["[LOG CORRELATION] SYNTHETIC EVENT SET", `Window: ${window} · Source: ${source}`, ...selected.map(event => `${event.time} ${event.source.toUpperCase()} · ${event.text}`), `Selected: ${selected.length}`, "Confidence: illustrative only · corroborate independent sources", "[SIMULATION] No network telemetry was collected."]);
  }

  // 화이트햇: 승인·범위·증거·개선·재점검 순서를 상태 기반으로 학습합니다.
  if (command === "scope-check") {
    const target = options["--target"] || args[0] || LAB_HOST;
    const approval = String(options["--approval"] || "").toLowerCase();
    if (target !== LAB_HOST || approval !== "approved") return fail(["SCOPE CHECK FAILED", `Target: ${target}`, "이 실습에서 허용된 대상은 training-target.local 하나뿐입니다.", "서면 승인 확인을 뜻하는 --approval approved가 반드시 필요합니다."]);
    state.assessment.scopeApproved = true;
    return ok(["[SCOPE / RULES OF ENGAGEMENT] APPROVED TRAINING SCOPE", `Target: ${LAB_HOST} (${LAB_IP})`, `Ticket: ${options["--ticket"] || "LAB-2026-001"}`, "Allowed: synthetic asset inventory, static configuration review, read-only service fixture inspection", "Not allowed: out-of-scope hosts, destructive testing, real credential use, data modification, denial of service", "Emergency contact and stop conditions: documented in the training brief", "[PASS] 사전 승인·범위 확인이 기록되었습니다."]);
  }
  if (command === "asset-inventory") {
    if (!state.assessment.scopeApproved) return fail(["먼저 scope-check로 승인 범위를 확인하세요."]);
    state.assessment.assetsReviewed = true;
    const assets = [
      { host: "training-target.local", address: "192.0.2.10", role: "web / application", scope: "in-scope" },
      { host: "admin.training-target.local", address: "192.0.2.11", role: "management portal", scope: "in-scope sample" },
      { host: "support.training-target.local", address: "192.0.2.12", role: "support API", scope: "in-scope sample" }
    ];
    if (options["--format"] === "json") return ok([JSON.stringify(assets, null, 2)]);
    if (options["--format"] === "csv") return ok(["host,address,role,scope", ...assets.map(item => [item.host, item.address, item.role, item.scope].join(","))]);
    return ok(["[ASSET INVENTORY] APPROVED TRAINING SCOPE", ...assets.map(item => `${item.host.padEnd(32)} ${item.address.padEnd(15)} ${item.role}`), `Scope: ${options["--scope"] || "approved"}`, `Format: ${options["--format"] || "table"}`, "Out-of-scope assets: excluded", "[PASS] 가상 자산 인벤토리가 작성되었습니다."]);
  }
  if (command === "service-review") {
    if (!state.assessment.scopeApproved || !state.assessment.assetsReviewed || !state.assessment.networkReviewed || !state.assessment.nmapReviewed) return fail(["서비스 검토 전에 scope-check → asset-inventory → ip → nmap -sV 순서를 완료하세요."]);
    state.assessment.servicesReviewed = true;
    const serviceRows = ["22/tcp sshd · management access should be restricted to the approved admin network", "80/tcp nginx · redirects to HTTPS should be reviewed", "443/tcp nginx · business-required web endpoint", "3306/tcp mysql · not externally exposed in the fixture", "legacy-sync.service · owner and approval status require confirmation"];
    const visibleServices = options["--only-exposed"] === true ? serviceRows.filter(line => /22\/tcp|80\/tcp|443\/tcp/.test(line)) : serviceRows;
    return ok(["[SERVICE REVIEW] BASELINE", ...visibleServices, ...(flags.has("--include-process") ? ["Process owner: nginx → www-data · sshd → root (sample mapping)"] : []), `Profile: ${options["--profile"] || "baseline"}`, "[PASS] 서비스 소유자·목적·노출 필요성을 검토했습니다."]);
  }
  if (command === "web-audit") {
    if (!state.assessment.servicesReviewed) return fail(["웹 점검 전에 승인 범위·자산 조사·서비스 검토를 완료하세요."]);
    state.assessment.webReviewed = true;
    const selectedChecks = ["headers", "cookies", "forms", "api"].filter(key => flags.has(`--${key}`));
    const checks = selectedChecks.length ? selectedChecks : ["headers", "cookies", "forms", "api"];
    const reviewRows = {
      headers: "Headers: X-Content-Type-Options present · CSP missing · Referrer-Policy review",
      cookies: "Cookies: Secure present · HttpOnly present · SameSite=Lax sample",
      forms: "Forms: server-side validation evidence required; no payloads submitted",
      api: "API: one sample role-boundary rule needs a negative authorization test in an approved test account"
    };
    return ok(["[WEB SECURITY REVIEW] SYNTHETIC BASELINE", `Checks: ${checks.join(", ")}`, ...checks.map(key => reviewRows[key]), "[PASS] 읽기 전용 구성 자료를 확인했습니다. 실제 URL 요청은 전송하지 않았습니다."]);
  }
  if (command === "tls-audit") {
    if (!state.assessment.webReviewed) return fail(["TLS 점검 전에 web-audit를 완료하세요."]);
    state.assessment.tlsReviewed = true;
    const host = options["--host"] || args[0] || LAB_HOST;
    const sections = [];
    if (!flags.size || flags.has("--protocols") || options["--profile"] === "strict") sections.push("TLS 1.2: enabled · TLS 1.3: enabled · TLS 1.0 / 1.1: disabled");
    if (!flags.size || flags.has("--certificate") || options["--profile"] === "strict") sections.push("Certificate: training certificate · chain, SAN, expiry, and key-use policy should be monitored");
    if (!flags.size || flags.has("--ciphers") || options["--profile"] === "strict") sections.push("Cipher suites: no weak suite found in the sample fixture · forward-secrecy policy reviewed");
    return ok(["[TLS CONFIGURATION REVIEW]", `Host: ${host} (synthetic record)`, ...sections, `Profile: ${options["--profile"] || "baseline"}`, "[PASS] 실제 TLS 핸드셰이크나 인증서 조회는 수행하지 않았습니다."]);
  }
  if (command === "access-review") {
    if (!state.assessment.webReviewed || !state.assessment.tlsReviewed) return fail(["인증·권한 검토 전에 web-audit와 tls-audit를 완료하세요."]);
    state.assessment.accessReviewed = true;
    const sections = [];
    if (!flags.size || flags.has("--mfa")) sections.push("MFA coverage: 82% (sample); remaining accounts need a policy review");
    if (!flags.size || flags.has("--roles")) sections.push("Roles: viewer / analyst / administrator · least-privilege matrix");
    if (!flags.size || flags.has("--sessions")) sections.push("Sessions: idle timeout 30 minutes · rotation and invalidation policy");
    return ok(["[IDENTITY / ACCESS REVIEW]", ...sections, "Evidence: role matrix, deny-case, session lifecycle records", "[PASS] 계정·권한·세션 정책 검토를 기록했습니다. 입력 검증은 별도 input-review 단계입니다."]);
  }
  if (command === "input-review") {
    if (!state.assessment.accessReviewed) return fail(["입력 검증 점검 전에 access-review를 완료하세요."]);
    state.assessment.inputReviewed = true;
    const sections = [];
    if (!flags.size || flags.has("--validation")) sections.push("Server-side validation: required for all untrusted input");
    if (!flags.size || flags.has("--encoding")) sections.push("Output encoding: context-aware HTML / attribute / URL encoding");
    if (!flags.size || flags.has("--errors")) sections.push("Error handling: avoid exposing stack traces or internal paths");
    return ok(["[INPUT HANDLING REVIEW] STATIC CHECKLIST", `Profile: ${options["--profile"] || "baseline"}`, ...sections, "Test method: fixed harmless fixtures only; no exploit payloads are sent", "[PASS] 비파괴 설계 점검을 기록했습니다."]);
  }
  if (command === "api-review") {
    if (!state.assessment.accessReviewed || !state.assessment.inputReviewed) return fail(["API 검토 전에 access-review와 input-review를 완료하세요."]);
    state.assessment.apiReviewed = true;
    const sections = [];
    if (!flags.size || flags.has("--roles")) sections.push("Roles: viewer / analyst / administrator · deny-by-default review");
    if (!flags.size || flags.has("--ownership")) sections.push("Object ownership: verify the server derives owner/tenant from session context");
    if (!flags.size || flags.has("--workflow")) sections.push("Business workflow: validate allowed state transitions and duplicate submission handling");
    return ok(["[API / BUSINESS LOGIC REVIEW] SYNTHETIC CHECKLIST", `Profile: ${options["--profile"] || "baseline"}`, ...sections, "Evidence: authorization matrix, ownership rules, and workflow test records", "[PASS] 고정 데이터만 검토했습니다. 실제 API 호출이나 데이터 변경은 하지 않았습니다."]);
  }
  if (command === "vuln-review") {
    const missing = [];
    if (!state.assessment.scopeApproved) missing.push("scope-check");
    if (!state.assessment.assetsReviewed) missing.push("asset-inventory");
    if (!state.assessment.servicesReviewed) missing.push("service-review");
    if (!state.assessment.webReviewed) missing.push("web-audit");
    if (!state.assessment.tlsReviewed) missing.push("tls-audit");
    if (!state.assessment.accessReviewed) missing.push("access-review");
    if (!state.assessment.inputReviewed) missing.push("input-review");
    if (!state.assessment.apiReviewed) missing.push("api-review");
    if (missing.length) return fail(["취약점 후보를 분류하기 전에 모든 기본 점검을 마쳐야 합니다.", `먼저 실행: ${missing.join(" → ")}`]);
    state.assessment.vulnerabilityReviewed = true;
    let findings = [
      { id: "WEB-001", category: "web", severity: "medium", text: "CSP header missing" },
      { id: "AUTH-001", category: "auth", severity: "medium", text: "MFA coverage gap" },
      { id: "SVC-001", category: "service", severity: "high", text: "legacy service owner not confirmed" },
      { id: "TLS-001", category: "tls", severity: "low", text: "certificate expiry tracking process needs evidence" }
    ];
    if (options["--category"]) findings = findings.filter(item => item.category === options["--category"]);
    if (options["--severity"]) findings = findings.filter(item => item.severity === options["--severity"]);
    return ok(["[VULNERABILITY TRIAGE] STATIC EVIDENCE ONLY", ...findings.map(item => `${item.id} · ${item.text} · ${item.severity.toUpperCase()} candidate`), `Profile: ${options["--profile"] || "baseline"} · category=${options["--category"] || "all"} · severity=${options["--severity"] || "all"}`, "No exploit payloads, credential attempts, file writes, or destructive tests were performed.", "[PASS] 후보를 분류했습니다. 확정 판정은 추가 승인·근거 검토가 필요합니다."]);
  }
  if (command === "evidence-collect") {
    if (!state.assessment.vulnerabilityReviewed) return fail(["먼저 vuln-review를 수행하세요."]);
    const finding = options["--finding"] || "WEB-001";
    state.assessment.evidenceCollected = true;
    return ok([`[EVIDENCE RECORD] ${finding}`, `Source: ${options["--source"] || "headers"} fixture`, "Captured: response header snapshot · policy baseline · lab timestamp", `Redaction: ${flags.has("--redact") ? "explicitly enabled" : "default safe redaction"}; secrets and personal data excluded`, `Metadata: ${flags.has("--metadata-only") ? "metadata only" : "metadata plus selected static fixture fields"}`, "Integrity label: SHA256:TRAINING-EVIDENCE (illustrative placeholder)", "[PASS] 증거 메타데이터를 가상 케이스 파일에 기록했습니다."]);
  }
  if (command === "finding-add") {
    if (!state.assessment.evidenceCollected) return fail(["먼저 evidence-collect로 근거를 등록하세요."]);
    const id = options["--id"] || "WEB-001";
    const severity = options["--severity"] || "medium";
    state.assessment.findingCreated = true;
    state.assessment.findingId = id;
    return ok([`[FINDING REGISTERED] ${id}`, `Severity: ${String(severity).toUpperCase()}`, `Title: ${options["--title"] || "CSP header missing"}`, "Evidence: evidence record linked", "Impact: browser-side content restrictions are weaker than intended", "Status: open · owner: application security", "[PASS] 발견 사항을 추적 가능한 형식으로 등록했습니다."]);
  }
  if (command === "remediation-plan") {
    if (!state.assessment.findingCreated) return fail(["먼저 finding-add로 발견 사항을 등록하세요."]);
    state.assessment.remediationPlanned = true;
    return ok([`[REMEDIATION PLAN] ${options["--finding"] || state.assessment.findingId || "WEB-001"}`, "Action: define a restrictive CSP based on application requirements", "Validation: test in staging and check required scripts/resources", `Owner: ${options["--owner"] || "appsec"} · Priority: ${options["--priority"] || "P2"}`, "Change control: approval, rollback plan, and change log required", "[PASS] 안전한 개선 계획을 작성했습니다. 운영 환경은 변경하지 않았습니다."]);
  }
  if (command === "retest") {
    if (!state.assessment.remediationPlanned) return fail(["먼저 remediation-plan으로 개선 계획을 기록하세요."]);
    state.assessment.retestPassed = true;
    const checks = String(options["--check"] || "headers,policy").split(",").map(value => value.trim());
    return ok([`[RETEST] ${options["--finding"] || state.assessment.findingId || "WEB-001"}`, ...checks.map(check => `${check}: ${check === "headers" ? "CSP present" : check === "policy" ? "policy matches approved baseline" : "PASS (sample check)"}`), ...(flags.has("--regression") ? ["Regression suite: passed (synthetic record)"] : []), "Result: remediated in simulation", "[PASS] 동일 점검 기준으로 재확인했습니다."]);
  }
  if (command === "assessment-status") return ok(["[AUTHORIZED ASSESSMENT STATUS]", ...assessmentStatusLines(), ...(flags.has("--verbose") ? ["Workflow: scope → asset inventory → network/service → web/TLS → identity/input/API → triage → evidence → finding → remediation → retest → report", `Session: ${state.history.length} commands recorded in local memory`] : [])]);

  // 블랙햇 경로: 시스템 침해 과정을 모델로 보여주되, 작동 가능한 침투·권한 상승·지속성 코드는 제공하지 않습니다.
  if (command === "intrusion-model") {
    const phase = String(options["--phase"] || args[0] || "recon").toLowerCase();
    const models = {
      recon: { key: "recon", title: "RECONNAISSANCE", lines: ["Attacker view: asset and service exposure map", "Defender signals: DNS, firewall, and web access metadata", "Learning point: public information can reveal an attack surface"] },
      "initial-access": { key: "initial", title: "INITIAL ACCESS CONCEPT", lines: ["Scenario: weak identity policy or an unnecessarily exposed management surface", "Defender signals: failed sign-ins, MFA events, WAF alerts, help-desk reports", "Learning point: validate controls only with approved test accounts and non-destructive checks"] },
      "privilege-change": { key: "privilege", title: "PRIVILEGE BOUNDARY", lines: ["Scenario: a service identity has more permissions than its job requires", "Defender signals: role-change audit, privileged process metadata, access-review drift", "Learning point: least privilege and separation of duties limit impact"] },
      persistence: { key: "persistence", title: "PERSISTENCE INDICATORS", lines: ["Scenario: an unapproved service record appears in the synthetic inventory", "Defender signals: startup inventory changes, file-integrity baseline mismatch, service-owner mismatch", "Learning point: compare approved baselines; do not create a persistence mechanism"] },
      "command-channel": { key: "channel", title: "COMMAND-CHANNEL INDICATORS", lines: ["Scenario: repeated outbound events appear at similar time intervals", "Defender signals: DNS/proxy/firewall flow summaries and endpoint timestamps", "Learning point: correlate multiple telemetry sources; no live channel is created"] },
      impact: { key: "impact", title: "SYSTEM IMPACT", lines: ["Confidentiality: sample record exposure risk", "Integrity: sample configuration mismatch", "Availability: one training service disruption scenario", "Learning point: preserve evidence, contain scope, restore a known-good baseline"] }
    };
    const model = models[phase];
    if (!model) return fail(["지원하는 phase: recon, initial-access, privilege-change, persistence, command-channel, impact", "예: intrusion-model --phase persistence"]);
    state.intrusion[model.key] = true;
    return ok([`[ATTACKER PERSPECTIVE MODEL] ${model.title}`, ...model.lines, "[SIMULATION] 이 단계는 사건 설명만 출력합니다. 실제 로그인·권한 변경·백도어·원격 통신·데이터 접근은 수행하지 않습니다."]);
  }
  if (command === "system-map") {
    state.intrusion.mapReviewed = true;
    const map = { edges: ["Internet", "nginx reverse proxy", "training application"], identity: ["analyst", "service", "administrator"], data: "synthetic records only", telemetry: ["auth logs", "endpoint events", "proxy/firewall summaries"] };
    if (options["--format"] === "json") return ok([JSON.stringify(map, null, 2)]);
    const details = flags.has("--detail") ? ["Trust boundaries: internet / reverse proxy / application / identity / synthetic data", "Telemetry: authentication / process inventory / service metadata / network flow"] : [];
    return ok(["[SYSTEM MAP] SYNTHETIC TRAINING NETWORK", "Internet edge → nginx reverse proxy → training application", "Identity boundary → analyst / service / administrator sample roles", "Data boundary → synthetic records only", "Monitoring → auth logs · endpoint events · proxy/firewall summaries", ...details, "[SIMULATION] 실재 시스템이나 계정은 존재하지 않습니다."]);
  }
  if (command === "access-path-model") {
    const caseName = options["--case"] || "weak-boundary";
    const cases = {
      "weak-boundary": "A sample API route is missing a documented deny-case test for the viewer role.",
      "stale-session": "A synthetic session remains marked active after its expected expiry window.",
      "overbroad-role": "A sample analyst role contains one permission that is not required by its business task."
    };
    if (!cases[caseName]) return fail(["access-path-model --case는 weak-boundary, stale-session, overbroad-role 중 하나여야 합니다."]);
    return ok(["[ACCESS CONTROL CASE] SYNTHETIC EXAMPLE", `Case: ${caseName}`, cases[caseName], "Evidence: authorization decision log and role matrix should be compared.", "No account, endpoint, or permission was accessed or modified."]);
  }
  if (command === "privilege-indicators") {
    const period = options["--since"] || "24h";
    if (!["1h", "24h", "7d"].includes(period)) return fail(["privilege-indicators --since는 1h, 24h, 7d 중 하나여야 합니다."]);
    const events = [
      { date: "2026-11-26", time: "14:08", text: "historical service owner review" },
      { date: "2026-11-29", time: "21:02", text: "previous-day permission review" },
      { date: "2026-11-30", time: "09:16", text: "role-change event outside approved change window" },
      { date: "2026-11-30", time: "09:17", text: "service identity permission-set drift" },
      { date: "2026-11-30", time: "09:18", text: "legacy-sync.service metadata differs from baseline" }
    ];
    const cutoff = period === "1h" ? "2026-11-30 08:30" : period === "24h" ? "2026-11-29 09:30" : "2026-11-23 09:30";
    const filtered = events.filter(event => `${event.date} ${event.time}` >= cutoff);
    state.intrusion.indicatorsReviewed = true;
    return ok(["[PRIVILEGE / PERSISTENCE INDICATORS] SYNTHETIC", `Window: ${period}`, ...filtered.map(event => `${event.date} ${event.time} ${event.text}`), `Displayed: ${filtered.length}`, "[+] 이벤트의 발생 주체·승인 기록·시스템 기준선을 함께 확인하세요. 실제 권한 변경은 발생하지 않습니다."]);
  }
  if (command === "system-impact") {
    const scope = options["--scope"] || "training";
    if (!["training", "endpoint", "service"].includes(scope)) return fail(["system-impact --scope는 training, endpoint, service 중 하나여야 합니다."]);
    const impactParts = { c: "Confidentiality: limited sample-record exposure scenario", i: "Integrity: configuration baseline mismatch scenario", a: "Availability: one isolated test service unavailable scenario" };
    const selected = options["--cia"] === true ? "cia" : String(options["--cia"] || "cia").toLowerCase().replace(/[^cia]/g, "");
    return ok(["[SYSTEM IMPACT REVIEW] SYNTHETIC", `Scope: ${scope}`, ...selected.split("").filter(key => impactParts[key]).map(key => impactParts[key]), "No records were read, exported, changed, or deleted."]);
  }

  // 백도어는 작동 가능한 설치·은닉·통신 기능이 없는 합성 사고 시나리오로만 다룹니다.
  if (command === "backdoor-lifecycle") {
    if (white) return fail(["backdoor-lifecycle은 공격 관점 학습 경로에서만 제공됩니다.", "실제 백도어 설치나 실행 기능은 포함하지 않습니다."]);
    state.incident.staged = true;
    return ok(["[ABSTRACT INCIDENT MODEL] BACKDOOR-LIKE ACTIVITY", "Phase 1 · unauthorized access indicator: unusual authentication event", "Phase 2 · persistence indicator: unapproved service metadata appears", "Phase 3 · communication indicator: periodic outbound event is logged", "Phase 4 · integrity indicator: sample baseline mismatch is recorded", "No executable, startup entry, hidden process, or remote-control channel is created.", "[SIMULATION] 모든 단계는 합성 로그 설명입니다."]);
  }
  if (command === "persistence-indicators") return ok(["[PERSISTENCE INDICATORS] SYNTHETIC DATA", "service inventory: legacy-sync.service · unexpected", "integrity manifest: SHA256:SAMPLE-MISMATCH", "system log: unapproved service metadata observed at 09:16", "이 결과는 흔적 분석용이며 실제 서비스나 파일은 생성되지 않았습니다."]);
  if (command === "command-channel-model") return ok(["[COMMUNICATION INDICATOR MODEL]", "Observation: periodic outbound events with similar intervals", "Useful telemetry: DNS/proxy/firewall flow summaries and endpoint event timestamps", "Do not infer a compromise from one indicator alone; correlate independent evidence.", "No connection or command channel is created."]);
  if (command === "impact-assess") return ok(["[IMPACT ASSESSMENT] SYNTHETIC SCENARIO", "Potential scope: one training endpoint, one test service record, one test account", "Business impact: availability and account trust require review", "Priority: preserve logs → contain host → rotate credentials → verify clean baseline", "No real accounts, devices, or services are affected."]);
  if (command === "backdoor-hunt") {
    if (!white) return fail(["backdoor-hunt는 방어자 경로에서만 사용할 수 있습니다."]);
    if (!state.incident.staged) return fail(["현재 가상 사고 데이터가 준비되지 않았습니다."]);
    state.incident.detected = true;
    state.incident.evidenceCollected = true;
    return ok(["[BACKDOOR HUNT] SYNTHETIC INCIDENT", "[FOUND] legacy-sync.service · 승인되지 않은 서비스 메타데이터", "[FOUND] /opt/lab/vendor-sync/agent.meta · 합성 무결성 불일치 기록", "[FOUND] 203.0.113.77 · 주기적 외부 이벤트(문서용 예약 IP)", "[EVIDENCE] 원본 로그와 기준 manifest를 보존했습니다.", "권고: 호스트 격리 → 의심 서비스 격리 → 인증정보 교체 → 무결성 확인"]);
  }
  if (command === "isolate-host") {
    if (!white) return fail(["isolate-host는 방어자 경로에서만 사용할 수 있습니다."]);
    if (!state.incident.detected) return fail(["먼저 backdoor-hunt로 증거를 확인하세요."]);
    state.incident.hostIsolated = true;
    return ok(["[CONTAINMENT] training-target endpoint isolated (SIMULATION)", "가상 시나리오의 격리 상태만 변경했습니다. 실제 네트워크 연결은 끊지 않았습니다."]);
  }
  if (command === "quarantine-service") {
    if (!white) return fail(["quarantine-service는 방어자 경로에서만 사용할 수 있습니다."]);
    if (!state.incident.detected) return fail(["먼저 backdoor-hunt로 의심 서비스 증거를 수집하세요."]);
    state.incident.serviceQuarantined = true;
    return ok(["[QUARANTINE] legacy-sync.service marked quarantined in the training scenario", "실제 서비스 정지·파일 이동·시스템 변경은 수행하지 않았습니다."]);
  }
  if (command === "rotate-credentials") {
    if (!white) return fail(["rotate-credentials는 방어자 경로에서만 사용할 수 있습니다."]);
    if (!state.incident.detected) return fail(["먼저 backdoor-hunt로 사고 여부를 확인하세요."]);
    state.incident.credentialsRotated = true;
    return ok(["[IDENTITY] training account credentials marked for rotation", "실제 비밀번호나 계정은 생성·변경·전송하지 않았습니다."]);
  }
  if (command === "integrity-check") {
    if (!white) return fail(["integrity-check는 방어자 경로에서만 사용할 수 있습니다."]);
    const missing = [];
    if (!state.incident.hostIsolated) missing.push("isolate-host");
    if (!state.incident.serviceQuarantined) missing.push("quarantine-service");
    if (!state.incident.credentialsRotated) missing.push("rotate-credentials");
    if (missing.length) return fail(["무결성 확인 전 필요한 단계가 남아 있습니다.", `먼저 실행: ${missing.join(", ")}`]);
    state.incident.integrityChecked = true;
    return ok(["[INTEGRITY CHECK] TRAINING BASELINE", "service inventory: no unexpected active service in clean snapshot", "manifest: SHA256:TRAINING-BASELINE · MATCH", "evidence copy: preserved", "[PASS] clean baseline verified (simulation)"]);
  }
  if (command === "restore-snapshot") {
    if (!white) return fail(["restore-snapshot은 방어자 경로에서만 사용할 수 있습니다."]);
    if (!state.incident.integrityChecked) return fail(["복구 전제 조건이 완료되지 않았습니다.", "필요 순서: backdoor-hunt → isolate-host → quarantine-service → rotate-credentials → integrity-check"]);
    state.incident.recovered = true;
    return ok(["[RECOVERY] clean training snapshot restored", "service inventory: clean", "integrity baseline: MATCH", "credentials: rotation recorded", "incident status: RECOVERED", "실제 파일·운영체제·서비스에는 아무 변경도 없습니다."]);
  }
  if (command === "incident-report") {
    if (!white) return fail(["incident-report는 방어자 사고 대응 경로에서만 사용할 수 있습니다."]);
    const incident = state.incident;
    const missing = [];
    if (!incident.detected) missing.push("backdoor-hunt");
    if (!incident.hostIsolated) missing.push("isolate-host");
    if (!incident.serviceQuarantined) missing.push("quarantine-service");
    if (!incident.credentialsRotated) missing.push("rotate-credentials");
    if (!incident.integrityChecked) missing.push("integrity-check");
    if (!incident.recovered) missing.push("restore-snapshot");
    if (missing.length) return fail(["사고 대응 보고서를 발행하기 전에 완료할 단계가 남아 있습니다.", ...missing.map(item => ` - ${item}`)]);
    return ok([
      "[INCIDENT RESPONSE REPORT] HACKHUB TRAINING SCENARIO",
      "Incident: synthetic unauthorized service / integrity indicator",
      `Evidence collected: ${incident.evidenceCollected ? "YES" : "NO"}`,
      `Host isolation: ${incident.hostIsolated ? "COMPLETE" : "PENDING"}`,
      `Service quarantine: ${incident.serviceQuarantined ? "COMPLETE" : "PENDING"}`,
      `Credential rotation: ${incident.credentialsRotated ? "RECORDED" : "PENDING"}`,
      `Integrity check: ${incident.integrityChecked ? "BASELINE MATCH" : "PENDING"}`,
      `Recovery: ${incident.recovered ? "RESTORED FROM CLEAN SNAPSHOT" : "PENDING"}`,
      "Limitations: all evidence and response states are synthetic; no real host, service, account, or file was changed.",
      "[PASS] 사고 대응 보고서가 생성되었습니다."
    ]);
  }
  if (command === "status") {
    if (white) return ok(["[AUTHORIZED ASSESSMENT STATUS]", ...assessmentStatusLines(), "[INCIDENT RESPONSE STATUS]", `detected                 ${state.incident.detected ? "[DONE]" : "[TODO]"}`, `host isolated            ${state.incident.hostIsolated ? "[DONE]" : "[TODO]"}`, `service quarantined      ${state.incident.serviceQuarantined ? "[DONE]" : "[TODO]"}`, `credentials rotated      ${state.incident.credentialsRotated ? "[DONE]" : "[TODO]"}`, `integrity checked        ${state.incident.integrityChecked ? "[DONE]" : "[TODO]"}`, `snapshot restored        ${state.incident.recovered ? "[DONE]" : "[TODO]"}`, "All values are stored only in this browser session."]);
    return ok(["[SYSTEM COMPROMISE LEARNING STATUS]", ...intrusionStatusLines(), `indicators reviewed      ${state.intrusion.indicatorsReviewed ? "[DONE]" : "[TODO]"}`, `system map reviewed      ${state.intrusion.mapReviewed ? "[DONE]" : "[TODO]"}`, `events correlated        ${state.intrusion.logsCorrelated ? "[DONE]" : "[TODO]"}`, `report generated         ${state.intrusion.reportGenerated ? "[DONE]" : "[TODO]"}`, "All values are synthetic training state."]);
  }
  if (command === "report") {
    if (white) {
      const a = state.assessment;
      const missing = [];
      if (!a.scopeApproved) missing.push("scope-check");
      if (!a.assetsReviewed) missing.push("asset-inventory");
      if (!a.servicesReviewed) missing.push("service-review");
      if (!a.webReviewed) missing.push("web-audit");
      if (!a.tlsReviewed) missing.push("tls-audit");
      if (!a.accessReviewed) missing.push("access-review");
      if (!a.inputReviewed) missing.push("input-review");
      if (!a.apiReviewed) missing.push("api-review");
      if (!a.vulnerabilityReviewed) missing.push("vuln-review");
      if (!a.evidenceCollected || !a.findingCreated) missing.push("evidence-collect → finding-add");
      if (!a.remediationPlanned) missing.push("remediation-plan");
      if (!a.retestPassed) missing.push("retest");
      if (missing.length) return fail(["보고서 최종 발행 전에 완료할 단계가 남아 있습니다.", ...missing.map(item => ` - ${item}`), "assessment-status로 현재 상태를 확인하세요."]);
      a.reportGenerated = true;
      const report = { title: "HACKHUB AUTHORIZED TRAINING", target: `${LAB_HOST} (${LAB_IP})`, authorization: "confirmed", method: "asset inventory · scoped service review · web/TLS/identity/input/API review · static evidence triage", findings: ["WEB-001 MEDIUM", "AUTH-001 MEDIUM candidate", "SVC-001 HIGH candidate"], remediation: "CSP policy review and approved change plan", retest: "WEB-001 PASS (simulation)", limitations: "no live traffic, exploit, credential attempt, or production change" };
      if (options["--format"] === "json") return ok([JSON.stringify(report, null, 2)]);
      return ok(["[FINAL PENETRATION TEST REPORT] HACKHUB AUTHORIZED TRAINING", `Target: ${report.target}`, "Authorization / scope: confirmed", `Method: ${report.method}`, `Findings: ${report.findings.join(" · ")}`, "Remediation: CSP policy review and approved change plan", "Retest: WEB-001 PASS (simulation)", ...(flags.has("--include-evidence") ? ["Evidence: redacted training fixtures · header snapshot · policy baseline · lab timestamp"] : []), ...(flags.has("--include-limitations") || !flags.has("--include-evidence") ? [`Limitations: ${report.limitations}`] : []), `Output format: ${options["--format"] || "text"}`, "[PASS] 보고서가 생성되었습니다."]);
    }
    const x = state.intrusion;
    const missing = [];
    if (!x.recon) missing.push("recon phase");
    if (!x.initial) missing.push("initial-access concept");
    if (!x.privilege) missing.push("privilege-boundary phase");
    if (!x.persistence) missing.push("persistence phase");
    if (!x.channel) missing.push("command-channel indicator phase");
    if (!x.impact) missing.push("impact phase");
    if (!x.indicatorsReviewed) missing.push("privilege-indicators --summary");
    if (!x.mapReviewed) missing.push("system-map --detail");
    if (!x.logsCorrelated) missing.push("log-correlate --window 1h");
    if (missing.length) return fail(["분석 보고서 작성 전에 완료할 단계가 남아 있습니다.", ...missing.map(item => ` - ${item}`), "status로 진행 상태를 확인하세요."]);
    x.reportGenerated = true;
    const report = { title: "SYSTEM INTRUSION ANALYSIS REPORT", phases: "reconnaissance · initial-access concept · privilege boundary · persistence indicators · command-channel indicators · impact", completed: "6/6", evidence: "synthetic logs and fixed configuration records", correlation: "auth → web → identity/service → network → integrity", defenderResponse: "preserve logs · contain affected scope · review identities · restore known-good baseline", limitations: "no live access, payload, malware, or data operation occurred" };
    if (options["--format"] === "json") return ok([JSON.stringify(report, null, 2)]);
    return ok(["[SYSTEM INTRUSION ANALYSIS REPORT] SIMULATION", `Phases: ${report.phases}`, `Completed phases: ${report.completed}`, ...(flags.has("--include-evidence") ? [`Evidence: ${report.evidence}`, `Correlation: ${report.correlation}`] : []), "Defender response: preserve logs · contain affected scope · review identities · restore known-good baseline", ...(flags.has("--include-limitations") || !flags.has("--include-evidence") ? [`Limitations: ${report.limitations}`] : []), `Output format: ${options["--format"] || "text"}`]);
  }

  // 옵션 사전이 없는 명령은 등록된 명령인지 마지막으로 확인
  const knownCommands = new Set([...(white ? COMMANDS_WHITE : COMMANDS_BLACK).map(item => item.name), "whois", "fail2ban-client", "nslookup", "host", "backdoor-hunt", "isolate-host", "quarantine-service", "rotate-credentials", "integrity-check", "restore-snapshot", "incident-report", "backdoor-lifecycle", "persistence-indicators", "command-channel-model", "impact-assess", "pwd", "ls", "cd", "cat", "head", "tail", "tree", "whoami", "hostname", "uname", "id", "history", "date", "echo", "status"]);
  if (knownCommands.has(command)) return ok([`${command}: 가상 명령 처리 완료`, `ARGUMENTS: ${args.join(" ") || "(none)"}`, `[SIMULATION] ${COMMAND_DESCRIPTIONS[command] || "교육용 샘플 결과"}`]);
  return fail([`명령을 찾을 수 없습니다: ${command}`, "help를 입력하면 현재 경로에서 사용할 수 있는 명령을 확인할 수 있습니다."]);
}


function runSimulatedCommand(raw, white) {
  // Preserve command output. Option descriptions are available through `help <command>`;
  // the simulator must not append a fabricated option-summary block to stdout.
  return runSimulatedCommandCore(raw, white);
}

function buildHelp(white) {
  const commands = white ? COMMANDS_WHITE : COMMANDS_BLACK;
  return ["사용 가능한 명령어 (SIMULATION ONLY)", ...commands.map(item => `  ${item.name.padEnd(16)} ${item.desc} · 옵션 ${((OPTION_CATALOG[item.name] || []).length)}개`), "", "help <명령어> 또는 man <명령어>: 명령별 옵션 전체 보기", "예: help nmap · help ip · help curl", "Tab: 명령어/옵션 자동완성 · ↑/↓: 명령 기록 · Ctrl+L: 화면 지우기"];
}

function getSuggestions(white, currentLine = "") {
  const commands = white ? COMMANDS_WHITE : COMMANDS_BLACK;
  const names = [...new Set(["help", "man", "clear", ...commands.map(item => item.name)])];
  const line = String(currentLine || "");
  const trailingSpace = /\s$/.test(line);
  const tokens = tokenize(line);
  if (!tokens.length || (tokens.length === 1 && !trailingSpace)) {
    const prefix = (tokens[0] || "").toLowerCase();
    return names.filter(name => name.toLowerCase().startsWith(prefix));
  }
  const command = tokens[0].toLowerCase();
  if (command === "help" || command === "man") {
    const prefix = trailingSpace ? "" : (tokens[tokens.length - 1] || "").toLowerCase();
    return names.filter(name => name.startsWith(prefix)).map(name => `${command} ${name}`);
  }
  const defs = OPTION_CATALOG[command] || [];
  const before = trailingSpace ? line : line.slice(0, line.lastIndexOf(" ") + 1);
  const partial = trailingSpace ? "" : (tokens[tokens.length - 1] || "");
  const previous = trailingSpace ? tokens[tokens.length - 1] : tokens.length > 1 ? tokens[tokens.length - 2] : "";
  const previousDef = getOptionDefinition(command, previous);
  if (previousDef?.value && trailingSpace) return previousDef.values.map(value => `${before}${value}`);
  if (partial.startsWith("-") || partial.startsWith("+") || trailingSpace) {
    const options = defs.map(def => def.flags[0]);
    const positionalHints = command === "ip" ? ["addr", "address", "link", "route", "neigh", "monitor"] : [LAB_HOST];
    const pool = trailingSpace && !defs.some(d => d.value && d.flags.includes(previous)) ? [...options, ...positionalHints] : options;
    return [...new Set(pool)].filter(option => option.toLowerCase().startsWith(partial)).map(option => `${before}${option}`);
  }
  if (previousDef?.value) return previousDef.values.filter(value => value.toLowerCase().startsWith(partial)).map(value => `${before}${value}`);
  if (command === "ip") return ["a", "addr", "address", "link", "route", "neigh", "monitor"].filter(value => value.startsWith(partial)).map(value => `${before}${value}`);
  if (["cd", "ls", "tree", "cat", "head", "tail"].includes(command)) {
    const paths = [...Object.keys(VIRTUAL_DIRS), ...Object.keys(VIRTUAL_FILES)].map(path => path.startsWith(state.cwd + "/") ? path.slice(state.cwd.length + 1) : path);
    return [...new Set(paths)].filter(path => path.toLowerCase().startsWith(partial.toLowerCase())).slice(0, 30).map(path => `${before}${path}`);
  }
  return [LAB_HOST, "training-target.local"].filter(value => value.toLowerCase().startsWith(partial)).map(value => `${before}${value}`);
}


/* ===================== DUEL ===================== */
function renderDuelSetup() {
  const white = state.path === "white";
  app.innerHTML = `<h1 class="${white ? "title-white" : "title-red"}">⌨ 자유 실습 터미널</h1><section class="panel"><p class="panel-copy">${white ? "허가된 학습 대상의 범위 안에서 명령어 문법과 진단 자료를 연습하세요." : "가상 시스템 장악 시나리오의 단계별 흔적과 이벤트를 자유롭게 분석하세요."}</p><button class="btn ${white ? "" : "red"}" onclick="startDuel()">▶ 터미널 열기</button><span class="back cancel-back" onclick="go('hub')">← 취소</span></section><div class="notice">실제 셸·네트워크·시스템 변경 기능은 없으며 모든 출력은 합성 학습 데이터입니다.</div>`;
}
function startDuel() {
  resetTerminalState();
  state.cwd = state.path === "white" ? "/home/analyst" : "/home/learner";
  go("duel");
}
function terminalMarkup(prompt, placeholder) {
  return `<section class="terminal-window" aria-label="HACKHUB 가상 터미널">
    <div class="terminal-titlebar"><span class="terminal-lights"><i></i><i></i><i></i></span><span class="terminal-title">${escapeHTML(prompt.replace(/\$$/, ""))} · HACKHUB LAB</span><span class="terminal-mode">SIMULATION</span></div>
    <div id="term" class="terminal" role="log" aria-live="polite" aria-label="터미널 출력"></div>
    <div class="terminal-inputbar"><span class="prompt-pre">${escapeHTML(prompt)}</span><input id="cmdInput" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="터미널 명령어 입력" placeholder="${escapeHTML(placeholder)}" /></div>
    <div class="terminal-status"><span>● 연결: LOCAL LAB</span><span>USER: ${escapeHTML(prompt.split("@")[0])}</span><span>NETWORK: DISABLED</span></div>
  </section>
  <div class="terminal-hint">실제 셸이 아닌 가상 터미널 · <b>Tab</b> 자동완성 · <b>↑ / ↓</b> 기록 · <b>Ctrl + L</b> 지우기 · <b>Enter</b> 실행</div>`;
}
function renderDuel() {
  const white = state.path === "white";
  const prompt = white ? "analyst@hackhub:/home/analyst$" : "learner@hackhub:/home/learner$";
  app.innerHTML = `
    <h1 class="${white ? "title-white" : "title-red"}">⌨ 자유 실습 터미널 — ${white ? "화이트햇 모의해킹" : "블랙햇 시스템 장악 분석"}</h1>
    <div class="mission-box ${white ? "" : "black"}">${white ? "범위·증거·개선·재점검 단계를 상태 기반으로 이어서 수행하세요." : "정찰·초기 침해 개념·권한 경계·지속성·통신·영향 단계를 가상 모델로 확인하세요."}<div class="hint">명령어: <code>help</code> · 현재 상태: <code>status</code></div></div>
    ${terminalMarkup(prompt, "명령어 입력 후 Enter")}
    ${white ? `<section class="panel incident-panel workflow-panel"><b class="section-label">모의해킹 진행 상태</b><div id="assessmentStatus" class="incident-status"></div></section>` : `<section class="panel incident-panel workflow-panel"><b class="section-label">시스템 침해 단계</b><div id="intrusionStatus" class="incident-status"></div></section>`}
    <div class="page-back"><span class="back" onclick="go('hub')">← 허브로 돌아가기</span></div>`;
  const term = document.getElementById("term");
  printLine(term, white ? "[LAB] 승인된 모의해킹 프로젝트 실습입니다. scope-check부터 시작하세요." : "[LAB] 가상 시스템 장악 시나리오를 개념적으로 분석합니다. intrusion-model --phase recon부터 시작하세요.", "l-sys");
  printLine(term, "Try: help · pwd · ls -la · assessment-status / status", "l-sys");
  updateIncidentPanel();
  updateWorkflowPanel();
  attachTerminalControls({ prompt, getSuggestions: current => getSuggestions(white, current), onSubmit: duelTurn });
}
function duelTurn(raw) {
  if (!raw) return;
  rememberCommand(raw);
  const white = state.path === "white";
  const term = document.getElementById("term");
  const prompt = white ? `analyst@hackhub:${state.cwd}$` : `learner@hackhub:${state.cwd}$`;
  printLine(term, `${prompt} ${raw}`, "l-user");
  const result = runSimulatedCommand(raw, white);
  result.lines.forEach(line => printLine(term, line, result.error ? "l-err" : "l-out"));
  updateIncidentPanel();
  updateWorkflowPanel();
  term.scrollTop = term.scrollHeight;
}
function updateIncidentPanel() {
  const panel = document.getElementById("incidentStatus");
  if (!panel) return;
  panel.innerHTML = incidentStatusLines().map(line => {
    const done = line.includes("[DONE]");
    return `<div class="incident-step ${done ? "is-done" : ""}"><span>${escapeHTML(line.replace(/\s+\[(?:DONE|TODO)\]$/, ""))}</span><b>${done ? "완료" : "대기"}</b></div>`;
  }).join("");
}

function updateWorkflowPanel() {
  const isWhite = state.path === "white";
  const panel = document.getElementById(isWhite ? "assessmentStatus" : "intrusionStatus");
  if (!panel) return;
  const rows = isWhite ? assessmentStatusLines() : intrusionStatusLines();
  panel.innerHTML = rows.map(line => {
    const done = line.includes("[DONE]");
    return `<div class="incident-step ${done ? "is-done" : ""}"><span>${escapeHTML(line.replace(/\s+\[(?:DONE|TODO)\]$/, ""))}</span><b>${done ? "완료" : "대기"}</b></div>`;
  }).join("");
}

/* ===================== TERMINAL KEYBOARD ===================== */
function syncTerminalPrompt() {
  const prefix = state.path === "white" ? "analyst" : "learner";
  const prompt = `${prefix}@hackhub:${state.cwd}$`;
  const promptNode = document.querySelector(".terminal-inputbar .prompt-pre");
  const titleNode = document.querySelector(".terminal-title");
  if (promptNode) promptNode.textContent = prompt;
  if (titleNode) titleNode.textContent = `${prompt} · HACKHUB LAB`;
}

function attachTerminalControls({ prompt, getSuggestions, onSubmit }) {
  const input = document.getElementById("cmdInput");
  if (!input) return;
  input.focus();
  const terminalWindow = input.closest(".terminal-window");
  if (terminalWindow) terminalWindow.addEventListener("click", event => {
    if (event.target !== input && !window.getSelection()?.toString()) input.focus();
  });
  input.addEventListener("input", () => { state.completion = null; });
  input.addEventListener("keydown", event => {
    if (event.key === "Enter") {
      event.preventDefault();
      const value = input.value.trim();
      input.value = "";
      state.completion = null;
      onSubmit(value);
      syncTerminalPrompt();
      if (!input.disabled) input.focus();
      return;
    }
    if (event.key === "Tab") { event.preventDefault(); autocomplete(input, getSuggestions); return; }
    if (event.key === "ArrowUp") { event.preventDefault(); historyNav(input, -1); return; }
    if (event.key === "ArrowDown") { event.preventDefault(); historyNav(input, 1); return; }
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "l") {
      event.preventDefault();
      const term = document.getElementById("term");
      if (term) { term.textContent = ""; printLine(term, `${prompt} 터미널 화면을 지웠습니다.`, "l-sys"); }
      return;
    }
    if (event.ctrlKey && event.key.toLowerCase() === "c") {
      event.preventDefault();
      if (input.value) {
        printLine(document.getElementById("term"), `${prompt} ${input.value} ^C`, "l-user");
        input.value = "";
        state.completion = null;
      }
    }
  });
}
function autocomplete(input, getSuggestionsForLine) {
  const current = input.value;
  let matches;
  if (state.completion && state.completion.lastValue === current) {
    matches = state.completion.matches;
    state.completion.index = (state.completion.index + 1) % matches.length;
  } else {
    matches = [...new Set(getSuggestionsForLine(current))];
    if (!matches.length) {
      const term = document.getElementById("term");
      printLine(term, "일치하는 옵션이 없습니다. help <명령어>로 해당 명령의 옵션을 확인하세요.", "l-sys");
      return;
    }
    state.completion = { matches, index: 0, lastValue: "" };
  }
  const chosen = state.completion.matches[state.completion.index];
  input.value = chosen;
  state.completion.lastValue = chosen;
  input.setSelectionRange(input.value.length, input.value.length);
  if (matches.length > 1) printLine(document.getElementById("term"), `자동완성 후보 ${state.completion.index + 1}/${matches.length}: ${chosen}`, "l-sys");
}
function historyNav(input, direction) {
  if (!state.history.length) return;
  if (direction < 0) {
    if (state.historyCursor === state.history.length) state.historyDraft = input.value;
    state.historyCursor = Math.max(0, state.historyCursor - 1);
    input.value = state.history[state.historyCursor] || "";
  } else if (state.historyCursor < state.history.length - 1) {
    state.historyCursor += 1;
    input.value = state.history[state.historyCursor] || "";
  } else {
    state.historyCursor = state.history.length;
    input.value = state.historyDraft;
  }
  state.completion = null;
  input.setSelectionRange(input.value.length, input.value.length);
}
function rememberCommand(command) { state.history.push(command); state.historyCursor = state.history.length; state.historyDraft = ""; state.completion = null; }
function resetTerminalState() { state.history = []; state.historyCursor = 0; state.historyDraft = ""; state.completion = null; }
function disableTerminalInput() { const input = document.getElementById("cmdInput"); if (input) input.disabled = true; }

/* ===================== UTILITIES ===================== */
function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function printLine(term, text, className = "l-out") {
  if (!term) return;
  const line = document.createElement("div");
  line.className = className;
  const raw = String(text);
  // Render only SGR color sequences generated by the local fixtures.
  // Text always enters through textContent/createTextNode, never innerHTML.
  const ansi = /\u001b\[([0-9;]+)m/g;
  const classes = {
    "01;31": "ansi-match", "31": "ansi-red",
    "01;32": "ansi-green", "32": "ansi-green",
    "33": "ansi-yellow", "36": "ansi-cyan", "1": "ansi-bold"
  };
  let cursor = 0, match, colored = false;
  while ((match = ansi.exec(raw)) !== null) {
    const classNameForCode = classes[match[1]];
    if (!classNameForCode) {
      if (match.index > cursor) line.appendChild(document.createTextNode(raw.slice(cursor, match.index)));
      line.appendChild(document.createTextNode(match[0]));
      cursor = ansi.lastIndex;
      continue;
    }
    if (match.index > cursor) line.appendChild(document.createTextNode(raw.slice(cursor, match.index)));
    const end = ansi.lastIndex;
    const reset = /\u001b\[0m/g;
    reset.lastIndex = end;
    const resetMatch = reset.exec(raw);
    if (!resetMatch) {
      line.appendChild(document.createTextNode(raw.slice(match.index)));
      cursor = raw.length;
      break;
    }
    const span = document.createElement("span");
    span.className = classNameForCode;
    span.textContent = raw.slice(end, resetMatch.index);
    line.appendChild(span);
    cursor = resetMatch.index + resetMatch[0].length;
    ansi.lastIndex = cursor;
    colored = true;
  }
  if (cursor < raw.length) line.appendChild(document.createTextNode(raw.slice(cursor)));
  if (!colored && !line.childNodes?.length) line.textContent = raw;
  term.appendChild(line);
  term.scrollTop = term.scrollHeight;
}
function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[char]);
}
function escapeJSString(value) { return String(value).replace(/\\/g, "\\\\").replace(/'/g, "\\'"); }

/* ===================== START ===================== */
render();