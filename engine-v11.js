/*
 * HACKHUB LAB v11 command engine
 * Standards-informed, read-only synthetic fixtures only.
 * No operating-system process, socket, DNS query, HTTP request or file write is executed.
 */
(function () {
  "use strict";

  const originalCore = runSimulatedCommandCore;
  const originalParser = parseCommandOptions;
  const ok = lines => ({ lines: Array.isArray(lines) ? lines : [String(lines)], error: false });
  const fail = lines => ({ lines: Array.isArray(lines) ? lines : [String(lines)], error: true });
  const has = (set, key) => set.has(key);
  const val = (values, key, fallback = undefined) => values[key] === undefined ? fallback : values[key];
  const VALID_HOSTS = new Set([LAB_HOST, "local", "localhost"]);
  const DOC_DATE = new Date(Date.UTC(2026, 10, 30, 0, 30, 0)); // 2026-11-30 09:30 KST

  function addOptions(command, definitions) {
    const existing = OPTION_CATALOG[command] || [];
    for (const definition of definitions) {
      const key = definition.flags.join("|");
      if (!existing.some(item => item.flags.join("|") === key || item.flags.some(flag => definition.flags.includes(flag)))) existing.push(definition);
    }
    OPTION_CATALOG[command] = existing;
  }

  // 추가 지원 범위만 등록한다. 목록은 해당 도구의 전체 옵션 목록을 뜻하지 않는다.
  addOptions("ping", [
    OPT("-I", "출발 인터페이스 또는 주소 지정(가상 표기)", "INTERFACE", ["eth0", "192.0.2.25"]),
    OPT("-t", "IPv4 TTL 지정(가상 표기)", "TTL", ["32", "64", "128"]),
    OPT("-p", "데이터 패딩 패턴 지정(내용은 전송하지 않음)", "PATTERN", ["ff", "00"]),
    OPT("-Q", "QoS/TOS 값 지정(가상 표기)", "TOS", ["0", "0x10", "0x20"]),
    OPT("-S", "소켓 송신 버퍼 크기 지정(가상 표기)", "BYTES", ["4096", "8192"]),
    OPT("-A", "적응형 간격 프로필 표시"),
    OPT("-B", "출발 주소 고정 동작 설명")
  ]);
  addOptions("traceroute", [
    OPT("-f", "첫 TTL/홉 번호 지정", "HOP", ["1", "2", "5"]),
    OPT("-z", "프로브 사이 대기 간격(초) 지정", "SECONDS", ["0.1", "0.5", "1"])
  ]);
  addOptions("grep", [
    OPT("-e", "검색 패턴을 명시적으로 지정", "PATTERN", ["Failed password", "error", "warning"]),
    OPT("-f", "가상 패턴 파일에서 검색 패턴 읽기", "FILE", ["/home/analyst/patterns.txt"]),
    OPT("-x", "전체 줄이 패턴과 일치해야 선택"),
    OPT("-q", "조용한 모드: 출력 없이 종료 상태만 판정"),
    OPT("-m", "최대 일치 줄 수", "COUNT", ["1", "2", "5"]),
    OPT("-s", "파일 접근 오류 메시지 억제")
  ]);
  addOptions("pwd", [OPT("-L", "논리 경로 표시(기본)") , OPT("-P", "물리 경로 표시(가상 파일시스템에는 심볼릭 링크 없음)")]);
  addOptions("history", [
    OPT("-c", "현재 브라우저 세션 명령 기록 삭제"), OPT("-d", "기록 번호 삭제", "OFFSET", ["1", "2", "3"]),
    OPT("-a", "현재 세션에서 새 명령을 저장한 것으로 표시(실제 파일 기록 없음)"),
    OPT("-n", "외부 기록 추가 읽기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-r", "기록 파일 읽기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-w", "기록 파일 쓰기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-p", "history expansion 예시 출력", "ARG", ["!!"]),
    OPT("-s", "인수를 하나의 명령 기록 항목으로 추가", "ARG", ["review complete"])
  ]);
  addOptions("date", [
    OPT("-d", "지정한 날짜/시간을 가상 시계로 해석", "STRING", ["yesterday", "tomorrow", "2026-11-29"]),
    OPT("-f", "가상 날짜 파일의 각 줄을 날짜로 해석", "FILE", ["/home/analyst/dates.txt"]),
    OPT("-I", "ISO 8601 날짜 형식으로 출력"), OPT("-R", "RFC 5322 날짜 형식으로 출력"),
    OPT("-r", "가상 파일의 수정 시각 사용", "FILE", ["/var/log/auth.log"]),
    OPT("-u", "UTC 시간대로 출력"), OPT("-s", "시스템 시각 설정 요청(읽기 전용 정책으로 실행 거부)", "STRING", ["2026-11-30 09:30:00"])
  ]);
  addOptions("uname", [OPT("-p", "프로세서 종류 표시(샘플)") , OPT("-i", "하드웨어 플랫폼 표시(샘플)")]);
  addOptions("whois", [OPT("--verbose", "조회 단계 상세 설명"), OPT("--no-recursion", "등록기관에서 등록대행자로의 재귀 조회 생략")]);
  addOptions("curl", [OPT("-d", "합성 요청 데이터 지정(전송하지 않음)", "DATA", ["q=training"])]);

  // whois -I는 주요 필드 요약이 아니라 IANA referral 흐름을 뜻한다.
  const whoisI = (OPTION_CATALOG.whois || []).find(item => item.flags.includes("-I"));
  if (whoisI) whoisI.description = "IANA WHOIS에 먼저 조회한 뒤 권한 있는 서버 referral을 따르는 동작(가상 설명)";

  // nslookup의 전통적인 -type=AAAA / -timeout=5 표기와 date의 +FORMAT 토큰을 보정한다.
  parseCommandOptions = function (command, rawArgs) {
    let args = [...rawArgs];
    if (command === "nslookup") {
      const expanded = [];
      for (const item of args) {
        const match = /^-(type|timeout|retry|port)=(.+)$/i.exec(item);
        if (match) expanded.push(`-${match[1].toLowerCase()}`, match[2]);
        else expanded.push(item);
      }
      args = expanded;
    }
    if (command === "date") {
      const formats = args.filter(item => item.startsWith("+") && item.length > 1);
      args = args.filter(item => !(item.startsWith("+") && item.length > 1));
      const parsed = originalParser(command, args);
      parsed.positionals.push(...formats);
      return parsed;
    }
    return originalParser(command, args);
  };

  formatCommandHelp = function (command) {
    const defs = OPTION_CATALOG[command] || [];
    const usage = {
      nmap: "nmap [SCAN TYPE] [OPTIONS] TARGET",
      ip: "ip [OPTIONS] OBJECT { COMMAND | help }",
      ss: "ss [OPTIONS] [FILTER]",
      netstat: "netstat [OPTIONS]",
      ping: "ping [OPTIONS] DESTINATION",
      traceroute: "traceroute [OPTIONS] DESTINATION",
      dig: "dig [@SERVER] NAME [TYPE] [QUERY OPTIONS]",
      curl: "curl [OPTIONS] URL",
      journalctl: "journalctl [OPTIONS]",
      grep: "grep [OPTIONS] PATTERN FILE",
      whois: "whois [OPTIONS] OBJECT",
      ps: "ps [OPTIONS]",
      lsof: "lsof [OPTIONS]",
      systemctl: "systemctl [OPTIONS] COMMAND [UNIT]",
      date: "date [OPTIONS] [+FORMAT]",
      history: "history [OPTIONS]"
    }[command] || `${command} [OPTIONS] [ARGUMENTS]`;
    const lines = [
      `${command.toUpperCase()} — HACKHUB LAB v11`,
      `Usage: ${usage}`,
      "지원 범위: 아래에 표시된 옵션만 구현되어 있습니다. 실제 프로그램의 전체 옵션 목록은 아닙니다.",
      "환경: SYNTHETIC FIXTURE · NETWORK DISABLED · READ ONLY",
      ""
    ];
    if (!defs.length) {
      if (command === "fail2ban-client") {
        lines.push("지원 하위 명령:", "  status [jail]   등록된 훈련 jail의 차단 통계 표시", "  ping            로컬 합성 서버 응답 확인", "  version         시뮬레이터 호환 버전 표시", "", "읽기 전용 제한: banip, unbanip, set, reload, start, stop 등의 상태 변경 하위 명령은 실행하지 않습니다.", "허용된 훈련 jail: sshd, nginx-auth", "[SIMULATION] 실제 Fail2Ban 서버나 방화벽은 조회·변경하지 않습니다.");
        return lines;
      }
      lines.push("이름이 HACKHUB 전용이거나 개별 옵션 사전이 아직 없습니다.", "help를 입력해 현재 학습 경로의 명령을 확인하세요.");
      return lines;
    }
    const width = Math.max(...defs.map(item => item.flags.join(", ").length), 12);
    for (const item of defs) lines.push(`  ${item.flags.join(", ").padEnd(width)}${item.value ? (item.optionalValue ? ` [=${item.value}]` : ` <${item.value}>`) : ""}  ${item.description}`);
    const notes = {
      nmap: ["-O는 OS 탐지, -sV는 서비스/버전 탐지입니다.", "-A는 OS·버전·기본 스크립트·traceroute를 묶으며 -p-를 의미하지 않습니다.", "-sn은 포트 스캔 없이 호스트 검색, -Pn은 호스트 검색 생략입니다."],
      ip: ["a/addr/address는 address 객체 별칭이며 -a/--all은 별도의 전역 옵션입니다.", "-c[=always|auto|never]는 색상 출력이며 JSON(-j)에서는 무시됩니다.", "-p/--pretty는 -j/--json 출력에 들여쓰기를 적용합니다.", "-br/--brief는 addr/link/neigh 일부 show 명령에서 지원됩니다."],
      ss: ["옵션 없는 ss는 listening이 아닌 열린 소켓 위주로 표시합니다.", "-l은 listening만, -a는 listening과 non-listening 모두 표시합니다."],
      curl: ["-I는 실제 HEAD 동작이며 응답 본문을 받지 않습니다.", "-X HEAD는 메서드 문자열만 바꾸므로 -I와 동일하지 않습니다.", "curl은 헤더 누락을 자동으로 'MISSING'이라고 분석하지 않습니다."],
      journalctl: ["-p warning은 warning 및 더 높은 우선순위(emerg~warning)를 포함합니다.", "-p FROM..TO는 두 경계를 포함하는 우선순위 범위입니다."],
      grep: ["-c는 일치한 줄 수입니다. 일치 문자열의 총 개수가 아닙니다.", "-F는 고정 문자열, -E는 확장 정규식, 기본은 기본 정규식(BRE)입니다."],
      whois: ["Debian whois의 -I는 IANA referral 조회를 뜻합니다. 요약 출력이 아닙니다."],
      ping: ["-c가 없으면 일반 ping은 중단 전까지 계속됩니다. 이 시뮬레이터는 제한된 응답 미리보기만 표시합니다."]
    }[command] || [];
    if (notes.length) lines.push("", "[SEMANTICS]");
    notes.forEach(note => lines.push(`  • ${note}`));
    lines.push("", "이 출력은 로컬 합성 데이터의 규칙을 재현합니다. 실제 운영체제/프로그램을 실행하지 않습니다.");
    return lines;
  };

  function parsedCommand(command, rawArgs) {
    const parsed = parseCommandOptions(command, rawArgs);
    if (parsed.errors.length) return { error: parsed.errors };
    const options = parsed.values || {};
    const flags = new Set((parsed.options || []).map(item => item.flag));
    return { parsed, options, flags, args: parsed.positionals || [] };
  }
  function validateNumeric(value, label, min, max, allowFloat = false) {
    const n = allowFloat ? Number.parseFloat(value) : Number(value);
    if (!Number.isFinite(n) || (!allowFloat && !Number.isInteger(n)) || n < min || n > max) return `${label} 값은 ${min}~${max}${allowFloat ? "(실수 가능)" : "(정수)"} 범위여야 합니다.`;
    return null;
  }
  function onlyTarget(args, command, required = true) {
    const targets = args.filter(item => !item.startsWith("+") && item !== "--");
    if (!targets.length && !required) return { target: LAB_HOST };
    if (targets.length !== 1) return { error: `${command}: 대상 인수는 정확히 하나가 필요합니다. 사용법: help ${command}` };
    if (!VALID_HOSTS.has(targets[0])) return { error: `${command}: 허용되지 않은 대상 '${targets[0]}'. 이 시뮬레이터는 ${LAB_HOST} fixture만 지원합니다.` };
    return { target: targets[0] === "local" || targets[0] === "localhost" ? LAB_HOST : targets[0] };
  }
  function linesResult(rows, opts = {}) {
    return { lines: rows, error: Boolean(opts.error) };
  }
  function humanBytes(bytes, base = 1024) {
    if (bytes < base) return `${bytes}B`;
    const units = base === 1000 ? ["B", "kB", "MB", "GB", "TB"] : ["B", "KiB", "MiB", "GiB", "TiB"];
    let value = bytes, index = 0;
    while (value >= base && index < units.length - 1) { value /= base; index++; }
    return `${value.toFixed(value >= 10 ? 0 : 1)}${units[index]}`;
  }

  const NMAP_FIXTURE = [
    { port: 22, proto: "tcp", state: "open", service: "ssh", version: "OpenSSH 9.2 (sample)", reason: "syn-ack", rstWindow: 4096, rank: 1 },
    { port: 80, proto: "tcp", state: "open", service: "http", version: "nginx 1.24 (sample)", reason: "syn-ack", rstWindow: 2048, rank: 2 },
    { port: 443, proto: "tcp", state: "open", service: "https", version: "nginx 1.24 (sample)", reason: "syn-ack", rstWindow: 1024, rank: 3 },
    { port: 3306, proto: "tcp", state: "filtered", service: "mysql", version: "", reason: "no-response", rstWindow: null, rank: 4 },
    { port: 8080, proto: "tcp", state: "closed", service: "http-proxy", version: "", reason: "reset", rstWindow: 0, rank: 5 },
    { port: 25, proto: "tcp", state: "closed", service: "smtp", version: "", reason: "reset", rstWindow: 0, rank: 6 },
    { port: 53, proto: "udp", state: "open|filtered", service: "domain", version: "", reason: "no-response", rank: 1 }
  ];

  function runNmap(rawArgs, white) {
    const p = parsedCommand("nmap", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help nmap"]);
    const { args, flags, options } = p;
    if (flags.has("-V")) return ok(["Nmap version 7.99 (HACKHUB LAB compatibility profile)"]);
    if (flags.has("-n") && flags.has("-R")) return fail(["nmap: -n(이름 해석 비활성화)과 -R(이름 해석 강제)은 함께 사용할 수 없습니다."]);
    if (flags.has("-4") && flags.has("-6")) return fail(["nmap: -4와 -6은 동시에 선택할 수 없습니다."]);
    const scanModes = ["-sS", "-sT", "-sU", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX", "-sO"].filter(flag => flags.has(flag));
    const tcpModes = scanModes.filter(flag => flag !== "-sU");
    if (tcpModes.length > 1 || (scanModes.includes("-sO") && scanModes.length > 1)) return fail([`nmap: incompatible scan combination: ${scanModes.join(", ")}`]);
    if (flags.has("-sL") && flags.has("-sn")) return fail(["nmap: -sL과 -sn은 서로 다른 호스트 검색 모드이므로 동시에 지정하지 마세요."]);
    if (flags.has("-sn") && flags.has("-Pn")) return fail(["nmap: -sn(호스트 검색만)과 -Pn(호스트 검색 생략)은 함께 사용하지 마세요."]);
    if (flags.has("-p") && flags.has("-p-")) return fail(["nmap: -p PORTS와 -p-는 동시에 사용할 수 없습니다."]);
    if (flags.has("-p") && (flags.has("-F") || flags.has("--top-ports"))) return fail(["nmap: 이 학습 엔진에서는 -p, -F, --top-ports 중 하나의 포트 선택 방식을 사용하세요."]);
    if (flags.has("-F") && flags.has("--top-ports")) return fail(["nmap: -F와 --top-ports는 동시에 선택할 수 없습니다."]);
    if (flags.has("-A") && (flags.has("-sC") || flags.has("-sV") || flags.has("-O"))) {
      // -A는 해당 기능을 이미 포함하므로 중복 옵션은 허용하되 중복 출력하지 않는다.
    }
    if (flags.has("--version-light") && flags.has("--version-all")) return fail(["nmap: --version-light와 --version-all은 함께 사용할 수 없습니다."]);
    if (flags.has("--version-intensity")) {
      const err = validateNumeric(options["--version-intensity"], "--version-intensity", 0, 9);
      if (err) return fail([`nmap: ${err}`]);
    }
    if (flags.has("-T")) {
      const err = validateNumeric(options["-T"], "-T", 0, 5);
      if (err) return fail([`nmap: ${err}`]);
    }
    for (const key of ["--top-ports", "--max-os-tries", "--max-retries"]) {
      if (flags.has(key)) {
        const err = validateNumeric(options[key], key, 1, key === "--top-ports" ? 65535 : 10);
        if (err) return fail([`nmap: ${err}`]);
      }
    }
    for (const key of ["--min-rate", "--max-rate"]) {
      if (flags.has(key)) { const err = validateNumeric(options[key], key, 1, 1000000); if (err) return fail([`nmap: ${err}`]); }
    }
    for (const key of ["--host-timeout", "--scan-delay", "--max-scan-delay", "--stats-every"]) {
      if (flags.has(key) && !/^\d+(?:ms|s|m|h)$/.test(String(options[key]))) return fail([`nmap: ${key} 값은 10ms, 5s, 1m처럼 지정해야 합니다.`]);
    }
    if (flags.has("--min-rate") && flags.has("--max-rate") && Number(options["--min-rate"]) > Number(options["--max-rate"])) return fail(["nmap: --min-rate는 --max-rate보다 클 수 없습니다."]);
    const targetInfo = onlyTarget(args, "nmap", true);
    if (targetInfo.error) return fail([targetInfo.error, "예시: nmap -sV -p 22,80,443 training-target.local"]);
    const target = targetInfo.target;
    if (white && !state.assessment.scopeApproved) return fail(["화이트햇 절차: 먼저 scope-check --target training-target.local --approval approved를 완료하세요."]);

    if (flags.has("-sL")) return ok([
      "Starting Nmap list scan (HACKHUB SIMULATION)",
      `Nmap target list: ${target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP})`,
      "Host status: not determined by list scan",
      "Port scan: not performed by -sL",
      "Name resolution: disabled by -n (if selected); otherwise not performed in this browser fixture",
      "[SIMULATION] Target enumeration only. No packet or DNS request was sent."
    ]);
    if (flags.has("-sn")) return ok([
      "Starting Nmap host discovery (HACKHUB SIMULATION)",
      `Nmap report for ${target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP})`,
      "Host status: up (synthetic discovery fixture)",
      "Port scan: disabled by -sn",
      "[SIMULATION] No port table is generated and no packets were sent."
    ]);

    const selectedScan = scanModes[0] || "default";
    if (selectedScan === "-sO") {
      const allProtocols = [{ number: 1, name: "icmp", state: "supported" }, { number: 6, name: "tcp", state: "supported" }, { number: 17, name: "udp", state: "supported" }, { number: 47, name: "gre", state: "not-observed" }];
      const requested = String(options["-p"] || "1,6,17,47").split(",");
      const wanted = new Set();
      for (const item of requested) {
        const range = /^(\d+)-(\d+)$/.exec(item);
        if (range) { const lo = Number(range[1]), hi = Number(range[2]); if (lo < 0 || hi > 255 || lo > hi) return fail(["nmap -sO: protocol range must be 0-255"]); for (let n = lo; n <= hi; n++) wanted.add(n); }
        else if (/^\d+$/.test(item) && Number(item) <= 255) wanted.add(Number(item));
        else return fail(["nmap -sO: use protocol numbers 0-255 with -p"]);
      }
      const protocols = allProtocols.filter(row => wanted.has(row.number));
      const lines = ["Starting Nmap IP protocol scan (HACKHUB SIMULATION)", `Nmap report for ${target}`, "PROTO  STATE          NAME", ...protocols.map(row => `${String(row.number).padEnd(6)} ${row.state.padEnd(14)} ${row.name}`), "[SIMULATION] IP protocol records only; no TCP/UDP port table and no packets sent."];
      return ok(lines);
    }

    const udpMode = selectedScan === "-sU";
    const mixedTcpUdp = scanModes.includes("-sU") && scanModes.some(mode => mode !== "-sU");
    const selectedProtocols = mixedTcpUdp ? new Set(["tcp", "udp"]) : new Set([udpMode ? "udp" : "tcp"]);
    const portSpec = flags.has("-p-") ? "1-65535" : options["-p"] || null;
    let chosen;
    if (portSpec) {
      const wanted = new Set();
      let currentProto = udpMode ? "udp" : "tcp";
      let hasProtocolQualifier = false;
      for (const rawPart of String(portSpec).split(",")) {
        const part = rawPart.trim();
        const prefix = /^(T|U):/i.exec(part);
        if (prefix) { currentProto = prefix[1].toUpperCase() === "U" ? "udp" : "tcp"; hasProtocolQualifier = true; }
        const protos = prefix || hasProtocolQualifier ? [currentProto] : mixedTcpUdp ? ["tcp", "udp"] : [currentProto];
        const spec = prefix ? part.slice(prefix[0].length) : part;
        const servicePorts = { ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, dns: 53, http: 80, pop3: 110, imap: 143, https: 443, mysql: 3306 };
        const isNumber = /^\d+$/.test(spec);
        if (isNumber || Object.prototype.hasOwnProperty.call(servicePorts, spec.toLowerCase())) {
          const n = isNumber ? Number(spec) : servicePorts[spec.toLowerCase()];
          if (n < 0 || n > 65535) return fail([`nmap: port range error ${part} (0-65535)`]);
          protos.forEach(proto => wanted.add(`${proto}:${n}`));
        } else if (/^\d*-\d*$/.test(spec) && spec.includes("-")) {
          const [startText, endText] = spec.split("-");
          const a = startText === "" ? 1 : Number(startText);
          const b = endText === "" ? 65535 : Number(endText);
          if (a < 0 || b > 65535 || a > b) return fail([`nmap: port range error ${part} (0-65535)`]);
          protos.forEach(proto => NMAP_FIXTURE.forEach(row => { if (row.proto === proto && row.port >= a && row.port <= b) wanted.add(`${proto}:${row.port}`); }));
        } else if (/[*?]/.test(spec) && /^[a-z*?][a-z0-9*?-]*$/i.test(spec)) {
          const escaped = spec.toLowerCase().replace(/[.+^${}()|[\]\\]/g, "\\        } else if (/^\d+-\d+$/.test(spec)) {
          const [a, b] = spec.split("-").map(Number);
          if (a < 0 || b > 65535 || a > b) return fail([`nmap: port range error ${part} (0-65535)`]);
          protos.forEach(proto => NMAP_FIXTURE.forEach(row => { if (row.proto === proto && row.port >= a && row.port <= b) wanted.add(`${proto}:${row.port}`); }));
        } else return fail([`nmap: 잘못된 포트 지정 '${part}'. 예: -p 80 또는 -p 22,80,443`]);").replace(/\*/g, ".*").replace(/\?/g, ".");
          const matcher = new RegExp(`^${escaped}/*
 * HACKHUB LAB v11 command engine
 * Standards-informed, read-only synthetic fixtures only.
 * No operating-system process, socket, DNS query, HTTP request or file write is executed.
 */
(function () {
  "use strict";

  const originalCore = runSimulatedCommandCore;
  const originalParser = parseCommandOptions;
  const ok = lines => ({ lines: Array.isArray(lines) ? lines : [String(lines)], error: false });
  const fail = lines => ({ lines: Array.isArray(lines) ? lines : [String(lines)], error: true });
  const has = (set, key) => set.has(key);
  const val = (values, key, fallback = undefined) => values[key] === undefined ? fallback : values[key];
  const VALID_HOSTS = new Set([LAB_HOST, "local", "localhost"]);
  const DOC_DATE = new Date(Date.UTC(2026, 10, 30, 0, 30, 0)); // 2026-11-30 09:30 KST

  function addOptions(command, definitions) {
    const existing = OPTION_CATALOG[command] || [];
    for (const definition of definitions) {
      const key = definition.flags.join("|");
      if (!existing.some(item => item.flags.join("|") === key || item.flags.some(flag => definition.flags.includes(flag)))) existing.push(definition);
    }
    OPTION_CATALOG[command] = existing;
  }

  // 추가 지원 범위만 등록한다. 목록은 해당 도구의 전체 옵션 목록을 뜻하지 않는다.
  addOptions("ping", [
    OPT("-I", "출발 인터페이스 또는 주소 지정(가상 표기)", "INTERFACE", ["eth0", "192.0.2.25"]),
    OPT("-t", "IPv4 TTL 지정(가상 표기)", "TTL", ["32", "64", "128"]),
    OPT("-p", "데이터 패딩 패턴 지정(내용은 전송하지 않음)", "PATTERN", ["ff", "00"]),
    OPT("-Q", "QoS/TOS 값 지정(가상 표기)", "TOS", ["0", "0x10", "0x20"]),
    OPT("-S", "소켓 송신 버퍼 크기 지정(가상 표기)", "BYTES", ["4096", "8192"]),
    OPT("-A", "적응형 간격 프로필 표시"),
    OPT("-B", "출발 주소 고정 동작 설명")
  ]);
  addOptions("traceroute", [
    OPT("-f", "첫 TTL/홉 번호 지정", "HOP", ["1", "2", "5"]),
    OPT("-z", "프로브 사이 대기 간격(초) 지정", "SECONDS", ["0.1", "0.5", "1"])
  ]);
  addOptions("grep", [
    OPT("-e", "검색 패턴을 명시적으로 지정", "PATTERN", ["Failed password", "error", "warning"]),
    OPT("-f", "가상 패턴 파일에서 검색 패턴 읽기", "FILE", ["/home/analyst/patterns.txt"]),
    OPT("-x", "전체 줄이 패턴과 일치해야 선택"),
    OPT("-q", "조용한 모드: 출력 없이 종료 상태만 판정"),
    OPT("-m", "최대 일치 줄 수", "COUNT", ["1", "2", "5"]),
    OPT("-s", "파일 접근 오류 메시지 억제")
  ]);
  addOptions("pwd", [OPT("-L", "논리 경로 표시(기본)") , OPT("-P", "물리 경로 표시(가상 파일시스템에는 심볼릭 링크 없음)")]);
  addOptions("history", [
    OPT("-c", "현재 브라우저 세션 명령 기록 삭제"), OPT("-d", "기록 번호 삭제", "OFFSET", ["1", "2", "3"]),
    OPT("-a", "현재 세션에서 새 명령을 저장한 것으로 표시(실제 파일 기록 없음)"),
    OPT("-n", "외부 기록 추가 읽기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-r", "기록 파일 읽기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-w", "기록 파일 쓰기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-p", "history expansion 예시 출력", "ARG", ["!!"]),
    OPT("-s", "인수를 하나의 명령 기록 항목으로 추가", "ARG", ["review complete"])
  ]);
  addOptions("date", [
    OPT("-d", "지정한 날짜/시간을 가상 시계로 해석", "STRING", ["yesterday", "tomorrow", "2026-11-29"]),
    OPT("-f", "가상 날짜 파일의 각 줄을 날짜로 해석", "FILE", ["/home/analyst/dates.txt"]),
    OPT("-I", "ISO 8601 날짜 형식으로 출력"), OPT("-R", "RFC 5322 날짜 형식으로 출력"),
    OPT("-r", "가상 파일의 수정 시각 사용", "FILE", ["/var/log/auth.log"]),
    OPT("-u", "UTC 시간대로 출력"), OPT("-s", "시스템 시각 설정 요청(읽기 전용 정책으로 실행 거부)", "STRING", ["2026-11-30 09:30:00"])
  ]);
  addOptions("uname", [OPT("-p", "프로세서 종류 표시(샘플)") , OPT("-i", "하드웨어 플랫폼 표시(샘플)")]);
  addOptions("whois", [OPT("--verbose", "조회 단계 상세 설명"), OPT("--no-recursion", "등록기관에서 등록대행자로의 재귀 조회 생략")]);
  addOptions("curl", [OPT("-d", "합성 요청 데이터 지정(전송하지 않음)", "DATA", ["q=training"])]);

  // whois -I는 주요 필드 요약이 아니라 IANA referral 흐름을 뜻한다.
  const whoisI = (OPTION_CATALOG.whois || []).find(item => item.flags.includes("-I"));
  if (whoisI) whoisI.description = "IANA WHOIS에 먼저 조회한 뒤 권한 있는 서버 referral을 따르는 동작(가상 설명)";

  // nslookup의 전통적인 -type=AAAA / -timeout=5 표기와 date의 +FORMAT 토큰을 보정한다.
  parseCommandOptions = function (command, rawArgs) {
    let args = [...rawArgs];
    if (command === "nslookup") {
      const expanded = [];
      for (const item of args) {
        const match = /^-(type|timeout|retry|port)=(.+)$/i.exec(item);
        if (match) expanded.push(`-${match[1].toLowerCase()}`, match[2]);
        else expanded.push(item);
      }
      args = expanded;
    }
    if (command === "date") {
      const formats = args.filter(item => item.startsWith("+") && item.length > 1);
      args = args.filter(item => !(item.startsWith("+") && item.length > 1));
      const parsed = originalParser(command, args);
      parsed.positionals.push(...formats);
      return parsed;
    }
    return originalParser(command, args);
  };

  formatCommandHelp = function (command) {
    const defs = OPTION_CATALOG[command] || [];
    const usage = {
      nmap: "nmap [SCAN TYPE] [OPTIONS] TARGET",
      ip: "ip [OPTIONS] OBJECT { COMMAND | help }",
      ss: "ss [OPTIONS] [FILTER]",
      netstat: "netstat [OPTIONS]",
      ping: "ping [OPTIONS] DESTINATION",
      traceroute: "traceroute [OPTIONS] DESTINATION",
      dig: "dig [@SERVER] NAME [TYPE] [QUERY OPTIONS]",
      curl: "curl [OPTIONS] URL",
      journalctl: "journalctl [OPTIONS]",
      grep: "grep [OPTIONS] PATTERN FILE",
      whois: "whois [OPTIONS] OBJECT",
      ps: "ps [OPTIONS]",
      lsof: "lsof [OPTIONS]",
      systemctl: "systemctl [OPTIONS] COMMAND [UNIT]",
      date: "date [OPTIONS] [+FORMAT]",
      history: "history [OPTIONS]"
    }[command] || `${command} [OPTIONS] [ARGUMENTS]`;
    const lines = [
      `${command.toUpperCase()} — HACKHUB LAB v11`,
      `Usage: ${usage}`,
      "지원 범위: 아래에 표시된 옵션만 구현되어 있습니다. 실제 프로그램의 전체 옵션 목록은 아닙니다.",
      "환경: SYNTHETIC FIXTURE · NETWORK DISABLED · READ ONLY",
      ""
    ];
    if (!defs.length) {
      if (command === "fail2ban-client") {
        lines.push("지원 하위 명령:", "  status [jail]   등록된 훈련 jail의 차단 통계 표시", "  ping            로컬 합성 서버 응답 확인", "  version         시뮬레이터 호환 버전 표시", "", "읽기 전용 제한: banip, unbanip, set, reload, start, stop 등의 상태 변경 하위 명령은 실행하지 않습니다.", "허용된 훈련 jail: sshd, nginx-auth", "[SIMULATION] 실제 Fail2Ban 서버나 방화벽은 조회·변경하지 않습니다.");
        return lines;
      }
      lines.push("이름이 HACKHUB 전용이거나 개별 옵션 사전이 아직 없습니다.", "help를 입력해 현재 학습 경로의 명령을 확인하세요.");
      return lines;
    }
    const width = Math.max(...defs.map(item => item.flags.join(", ").length), 12);
    for (const item of defs) lines.push(`  ${item.flags.join(", ").padEnd(width)}${item.value ? (item.optionalValue ? ` [=${item.value}]` : ` <${item.value}>`) : ""}  ${item.description}`);
    const notes = {
      nmap: ["-O는 OS 탐지, -sV는 서비스/버전 탐지입니다.", "-A는 OS·버전·기본 스크립트·traceroute를 묶으며 -p-를 의미하지 않습니다.", "-sn은 포트 스캔 없이 호스트 검색, -Pn은 호스트 검색 생략입니다."],
      ip: ["a/addr/address는 address 객체 별칭이며 -a/--all은 별도의 전역 옵션입니다.", "-c[=always|auto|never]는 색상 출력이며 JSON(-j)에서는 무시됩니다.", "-p/--pretty는 -j/--json 출력에 들여쓰기를 적용합니다.", "-br/--brief는 addr/link/neigh 일부 show 명령에서 지원됩니다."],
      ss: ["옵션 없는 ss는 listening이 아닌 열린 소켓 위주로 표시합니다.", "-l은 listening만, -a는 listening과 non-listening 모두 표시합니다."],
      curl: ["-I는 실제 HEAD 동작이며 응답 본문을 받지 않습니다.", "-X HEAD는 메서드 문자열만 바꾸므로 -I와 동일하지 않습니다.", "curl은 헤더 누락을 자동으로 'MISSING'이라고 분석하지 않습니다."],
      journalctl: ["-p warning은 warning 및 더 높은 우선순위(emerg~warning)를 포함합니다.", "-p FROM..TO는 두 경계를 포함하는 우선순위 범위입니다."],
      grep: ["-c는 일치한 줄 수입니다. 일치 문자열의 총 개수가 아닙니다.", "-F는 고정 문자열, -E는 확장 정규식, 기본은 기본 정규식(BRE)입니다."],
      whois: ["Debian whois의 -I는 IANA referral 조회를 뜻합니다. 요약 출력이 아닙니다."],
      ping: ["-c가 없으면 일반 ping은 중단 전까지 계속됩니다. 이 시뮬레이터는 제한된 응답 미리보기만 표시합니다."]
    }[command] || [];
    if (notes.length) lines.push("", "[SEMANTICS]");
    notes.forEach(note => lines.push(`  • ${note}`));
    lines.push("", "이 출력은 로컬 합성 데이터의 규칙을 재현합니다. 실제 운영체제/프로그램을 실행하지 않습니다.");
    return lines;
  };

  function parsedCommand(command, rawArgs) {
    const parsed = parseCommandOptions(command, rawArgs);
    if (parsed.errors.length) return { error: parsed.errors };
    const options = parsed.values || {};
    const flags = new Set((parsed.options || []).map(item => item.flag));
    return { parsed, options, flags, args: parsed.positionals || [] };
  }
  function validateNumeric(value, label, min, max, allowFloat = false) {
    const n = allowFloat ? Number.parseFloat(value) : Number(value);
    if (!Number.isFinite(n) || (!allowFloat && !Number.isInteger(n)) || n < min || n > max) return `${label} 값은 ${min}~${max}${allowFloat ? "(실수 가능)" : "(정수)"} 범위여야 합니다.`;
    return null;
  }
  function onlyTarget(args, command, required = true) {
    const targets = args.filter(item => !item.startsWith("+") && item !== "--");
    if (!targets.length && !required) return { target: LAB_HOST };
    if (targets.length !== 1) return { error: `${command}: 대상 인수는 정확히 하나가 필요합니다. 사용법: help ${command}` };
    if (!VALID_HOSTS.has(targets[0])) return { error: `${command}: 허용되지 않은 대상 '${targets[0]}'. 이 시뮬레이터는 ${LAB_HOST} fixture만 지원합니다.` };
    return { target: targets[0] === "local" || targets[0] === "localhost" ? LAB_HOST : targets[0] };
  }
  function linesResult(rows, opts = {}) {
    return { lines: rows, error: Boolean(opts.error) };
  }
  function humanBytes(bytes, base = 1024) {
    if (bytes < base) return `${bytes}B`;
    const units = base === 1000 ? ["B", "kB", "MB", "GB", "TB"] : ["B", "KiB", "MiB", "GiB", "TiB"];
    let value = bytes, index = 0;
    while (value >= base && index < units.length - 1) { value /= base; index++; }
    return `${value.toFixed(value >= 10 ? 0 : 1)}${units[index]}`;
  }

  const NMAP_FIXTURE = [
    { port: 22, proto: "tcp", state: "open", service: "ssh", version: "OpenSSH 9.2 (sample)", reason: "syn-ack", rstWindow: 4096, rank: 1 },
    { port: 80, proto: "tcp", state: "open", service: "http", version: "nginx 1.24 (sample)", reason: "syn-ack", rstWindow: 2048, rank: 2 },
    { port: 443, proto: "tcp", state: "open", service: "https", version: "nginx 1.24 (sample)", reason: "syn-ack", rstWindow: 1024, rank: 3 },
    { port: 3306, proto: "tcp", state: "filtered", service: "mysql", version: "", reason: "no-response", rstWindow: null, rank: 4 },
    { port: 8080, proto: "tcp", state: "closed", service: "http-proxy", version: "", reason: "reset", rstWindow: 0, rank: 5 },
    { port: 25, proto: "tcp", state: "closed", service: "smtp", version: "", reason: "reset", rstWindow: 0, rank: 6 },
    { port: 53, proto: "udp", state: "open|filtered", service: "domain", version: "", reason: "no-response", rank: 1 }
  ];

  function runNmap(rawArgs, white) {
    const p = parsedCommand("nmap", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help nmap"]);
    const { args, flags, options } = p;
    if (flags.has("-V")) return ok(["Nmap version 7.99 (HACKHUB LAB compatibility profile)"]);
    if (flags.has("-n") && flags.has("-R")) return fail(["nmap: -n(이름 해석 비활성화)과 -R(이름 해석 강제)은 함께 사용할 수 없습니다."]);
    if (flags.has("-4") && flags.has("-6")) return fail(["nmap: -4와 -6은 동시에 선택할 수 없습니다."]);
    const scanModes = ["-sS", "-sT", "-sU", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX", "-sO"].filter(flag => flags.has(flag));
    const tcpModes = scanModes.filter(flag => flag !== "-sU");
    if (tcpModes.length > 1 || (scanModes.includes("-sO") && scanModes.length > 1)) return fail([`nmap: incompatible scan combination: ${scanModes.join(", ")}`]);
    if (flags.has("-sL") && flags.has("-sn")) return fail(["nmap: -sL과 -sn은 서로 다른 호스트 검색 모드이므로 동시에 지정하지 마세요."]);
    if (flags.has("-sn") && flags.has("-Pn")) return fail(["nmap: -sn(호스트 검색만)과 -Pn(호스트 검색 생략)은 함께 사용하지 마세요."]);
    if (flags.has("-p") && flags.has("-p-")) return fail(["nmap: -p PORTS와 -p-는 동시에 사용할 수 없습니다."]);
    if (flags.has("-p") && (flags.has("-F") || flags.has("--top-ports"))) return fail(["nmap: 이 학습 엔진에서는 -p, -F, --top-ports 중 하나의 포트 선택 방식을 사용하세요."]);
    if (flags.has("-F") && flags.has("--top-ports")) return fail(["nmap: -F와 --top-ports는 동시에 선택할 수 없습니다."]);
    if (flags.has("-A") && (flags.has("-sC") || flags.has("-sV") || flags.has("-O"))) {
      // -A는 해당 기능을 이미 포함하므로 중복 옵션은 허용하되 중복 출력하지 않는다.
    }
    if (flags.has("--version-light") && flags.has("--version-all")) return fail(["nmap: --version-light와 --version-all은 함께 사용할 수 없습니다."]);
    if (flags.has("--version-intensity")) {
      const err = validateNumeric(options["--version-intensity"], "--version-intensity", 0, 9);
      if (err) return fail([`nmap: ${err}`]);
    }
    if (flags.has("-T")) {
      const err = validateNumeric(options["-T"], "-T", 0, 5);
      if (err) return fail([`nmap: ${err}`]);
    }
    for (const key of ["--top-ports", "--max-os-tries", "--max-retries"]) {
      if (flags.has(key)) {
        const err = validateNumeric(options[key], key, 1, key === "--top-ports" ? 65535 : 10);
        if (err) return fail([`nmap: ${err}`]);
      }
    }
    for (const key of ["--min-rate", "--max-rate"]) {
      if (flags.has(key)) { const err = validateNumeric(options[key], key, 1, 1000000); if (err) return fail([`nmap: ${err}`]); }
    }
    for (const key of ["--host-timeout", "--scan-delay", "--max-scan-delay", "--stats-every"]) {
      if (flags.has(key) && !/^\d+(?:ms|s|m|h)$/.test(String(options[key]))) return fail([`nmap: ${key} 값은 10ms, 5s, 1m처럼 지정해야 합니다.`]);
    }
    if (flags.has("--min-rate") && flags.has("--max-rate") && Number(options["--min-rate"]) > Number(options["--max-rate"])) return fail(["nmap: --min-rate는 --max-rate보다 클 수 없습니다."]);
    const targetInfo = onlyTarget(args, "nmap", true);
    if (targetInfo.error) return fail([targetInfo.error, "예시: nmap -sV -p 22,80,443 training-target.local"]);
    const target = targetInfo.target;
    if (white && !state.assessment.scopeApproved) return fail(["화이트햇 절차: 먼저 scope-check --target training-target.local --approval approved를 완료하세요."]);

    if (flags.has("-sL")) return ok([
      "Starting Nmap list scan (HACKHUB SIMULATION)",
      `Nmap target list: ${target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP})`,
      "Host status: not determined by list scan",
      "Port scan: not performed by -sL",
      "Name resolution: disabled by -n (if selected); otherwise not performed in this browser fixture",
      "[SIMULATION] Target enumeration only. No packet or DNS request was sent."
    ]);
    if (flags.has("-sn")) return ok([
      "Starting Nmap host discovery (HACKHUB SIMULATION)",
      `Nmap report for ${target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP})`,
      "Host status: up (synthetic discovery fixture)",
      "Port scan: disabled by -sn",
      "[SIMULATION] No port table is generated and no packets were sent."
    ]);

    const selectedScan = scanModes[0] || "default";
    if (selectedScan === "-sO") {
      const allProtocols = [{ number: 1, name: "icmp", state: "supported" }, { number: 6, name: "tcp", state: "supported" }, { number: 17, name: "udp", state: "supported" }, { number: 47, name: "gre", state: "not-observed" }];
      const requested = String(options["-p"] || "1,6,17,47").split(",");
      const wanted = new Set();
      for (const item of requested) {
        const range = /^(\d+)-(\d+)$/.exec(item);
        if (range) { const lo = Number(range[1]), hi = Number(range[2]); if (lo < 0 || hi > 255 || lo > hi) return fail(["nmap -sO: protocol range must be 0-255"]); for (let n = lo; n <= hi; n++) wanted.add(n); }
        else if (/^\d+$/.test(item) && Number(item) <= 255) wanted.add(Number(item));
        else return fail(["nmap -sO: use protocol numbers 0-255 with -p"]);
      }
      const protocols = allProtocols.filter(row => wanted.has(row.number));
      const lines = ["Starting Nmap IP protocol scan (HACKHUB SIMULATION)", `Nmap report for ${target}`, "PROTO  STATE          NAME", ...protocols.map(row => `${String(row.number).padEnd(6)} ${row.state.padEnd(14)} ${row.name}`), "[SIMULATION] IP protocol records only; no TCP/UDP port table and no packets sent."];
      return ok(lines);
    }

    const udpMode = selectedScan === "-sU";
    const mixedTcpUdp = scanModes.includes("-sU") && scanModes.some(mode => mode !== "-sU");
    const selectedProtocols = mixedTcpUdp ? new Set(["tcp", "udp"]) : new Set([udpMode ? "udp" : "tcp"]);
    const portSpec = flags.has("-p-") ? "1-65535" : options["-p"] || null;
    let chosen;
    if (portSpec) {
      const wanted = new Set();
      let currentProto = udpMode ? "udp" : "tcp";
      let hasProtocolQualifier = false;
      for (const rawPart of String(portSpec).split(",")) {
        const part = rawPart.trim();
        const prefix = /^(T|U):/i.exec(part);
        if (prefix) { currentProto = prefix[1].toUpperCase() === "U" ? "udp" : "tcp"; hasProtocolQualifier = true; }
        const protos = prefix || hasProtocolQualifier ? [currentProto] : mixedTcpUdp ? ["tcp", "udp"] : [currentProto];
        const spec = prefix ? part.slice(prefix[0].length) : part;
        const servicePorts = { ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, dns: 53, http: 80, pop3: 110, imap: 143, https: 443, mysql: 3306 };
        const isNumber = /^\d+$/.test(spec);
        if (isNumber || Object.prototype.hasOwnProperty.call(servicePorts, spec.toLowerCase())) {
          const n = isNumber ? Number(spec) : servicePorts[spec.toLowerCase()];
          if (n < 0 || n > 65535) return fail([`nmap: port range error ${part} (0-65535)`]);
          protos.forEach(proto => wanted.add(`${proto}:${n}`));
, "i");
          protos.forEach(proto => NMAP_FIXTURE.forEach(row => { if (row.proto === proto && matcher.test(row.service)) wanted.add(`${proto}:${row.port}`); }));
        } else return fail([`nmap: 잘못된 포트 지정 '${part}'. 예: -p 80, -p 1-1024, -p http*`]);
      }
      chosen = NMAP_FIXTURE.filter(row => wanted.has(`${row.proto}:${row.port}`));
    } else if (flags.has("-F")) {
      chosen = NMAP_FIXTURE.filter(row => row.rank <= 100 && selectedProtocols.has(row.proto));
    } else if (flags.has("--top-ports")) {
      const count = Number(options["--top-ports"]);
      chosen = NMAP_FIXTURE.filter(row => selectedProtocols.has(row.proto) && row.rank <= count);
    } else {
      chosen = NMAP_FIXTURE.filter(row => selectedProtocols.has(row.proto));
    }

    if (options["--exclude-ports"]) {
      const excluded = new Set();
      for (const part of String(options["--exclude-ports"]).split(",")) {
        const item = part.trim();
        const prefix = /^(T|U):/i.exec(item);
        const proto = prefix ? (prefix[1].toUpperCase() === "U" ? "udp" : "tcp") : (udpMode ? "udp" : "tcp");
        const spec = prefix ? item.slice(prefix[0].length) : item;
        if (/^\d+$/.test(spec)) {
          const n = Number(spec); if (n < 1 || n > 65535) return fail([`nmap: 제외 포트 '${item}'는 1~65535 범위여야 합니다.`]);
          excluded.add(`${proto}:${n}`);
        }
        else if (/^\d*-\d*$/.test(spec) && spec.includes("-")) {
          const [startText, endText] = spec.split("-");
          const a = startText === "" ? 1 : Number(startText);
          const b = endText === "" ? 65535 : Number(endText);
          if (a < 1 || b > 65535 || a > b) return fail([`nmap: 잘못된 제외 포트 범위 '${item}'`]);
          NMAP_FIXTURE.forEach(row => { if (row.proto === proto && row.port >= a && row.port <= b) excluded.add(`${proto}:${row.port}`); });
        } else if (/[*?]/.test(spec) && /^[a-z*?][a-z0-9*?-]*$/i.test(spec)) {
          const escaped = spec.toLowerCase().replace(/[.+^${}()|[\]\\]/g, "\\        else if (/^\d+-\d+$/.test(spec)) {
          const [a, b] = spec.split("-").map(Number);
          if (a < 1 || b > 65535 || a > b) return fail([`nmap: 잘못된 제외 포트 범위 '${item}'`]);
          NMAP_FIXTURE.forEach(row => { if (row.proto === proto && row.port >= a && row.port <= b) excluded.add(`${proto}:${row.port}`); });
        } else return fail([`nmap: 잘못된 제외 포트 '${item}'`]);").replace(/\*/g, ".*").replace(/\?/g, ".");
          const matcher = new RegExp(`^${escaped}/*
 * HACKHUB LAB v11 command engine
 * Standards-informed, read-only synthetic fixtures only.
 * No operating-system process, socket, DNS query, HTTP request or file write is executed.
 */
(function () {
  "use strict";

  const originalCore = runSimulatedCommandCore;
  const originalParser = parseCommandOptions;
  const ok = lines => ({ lines: Array.isArray(lines) ? lines : [String(lines)], error: false });
  const fail = lines => ({ lines: Array.isArray(lines) ? lines : [String(lines)], error: true });
  const has = (set, key) => set.has(key);
  const val = (values, key, fallback = undefined) => values[key] === undefined ? fallback : values[key];
  const VALID_HOSTS = new Set([LAB_HOST, "local", "localhost"]);
  const DOC_DATE = new Date(Date.UTC(2026, 10, 30, 0, 30, 0)); // 2026-11-30 09:30 KST

  function addOptions(command, definitions) {
    const existing = OPTION_CATALOG[command] || [];
    for (const definition of definitions) {
      const key = definition.flags.join("|");
      if (!existing.some(item => item.flags.join("|") === key || item.flags.some(flag => definition.flags.includes(flag)))) existing.push(definition);
    }
    OPTION_CATALOG[command] = existing;
  }

  // 추가 지원 범위만 등록한다. 목록은 해당 도구의 전체 옵션 목록을 뜻하지 않는다.
  addOptions("ping", [
    OPT("-I", "출발 인터페이스 또는 주소 지정(가상 표기)", "INTERFACE", ["eth0", "192.0.2.25"]),
    OPT("-t", "IPv4 TTL 지정(가상 표기)", "TTL", ["32", "64", "128"]),
    OPT("-p", "데이터 패딩 패턴 지정(내용은 전송하지 않음)", "PATTERN", ["ff", "00"]),
    OPT("-Q", "QoS/TOS 값 지정(가상 표기)", "TOS", ["0", "0x10", "0x20"]),
    OPT("-S", "소켓 송신 버퍼 크기 지정(가상 표기)", "BYTES", ["4096", "8192"]),
    OPT("-A", "적응형 간격 프로필 표시"),
    OPT("-B", "출발 주소 고정 동작 설명")
  ]);
  addOptions("traceroute", [
    OPT("-f", "첫 TTL/홉 번호 지정", "HOP", ["1", "2", "5"]),
    OPT("-z", "프로브 사이 대기 간격(초) 지정", "SECONDS", ["0.1", "0.5", "1"])
  ]);
  addOptions("grep", [
    OPT("-e", "검색 패턴을 명시적으로 지정", "PATTERN", ["Failed password", "error", "warning"]),
    OPT("-f", "가상 패턴 파일에서 검색 패턴 읽기", "FILE", ["/home/analyst/patterns.txt"]),
    OPT("-x", "전체 줄이 패턴과 일치해야 선택"),
    OPT("-q", "조용한 모드: 출력 없이 종료 상태만 판정"),
    OPT("-m", "최대 일치 줄 수", "COUNT", ["1", "2", "5"]),
    OPT("-s", "파일 접근 오류 메시지 억제")
  ]);
  addOptions("pwd", [OPT("-L", "논리 경로 표시(기본)") , OPT("-P", "물리 경로 표시(가상 파일시스템에는 심볼릭 링크 없음)")]);
  addOptions("history", [
    OPT("-c", "현재 브라우저 세션 명령 기록 삭제"), OPT("-d", "기록 번호 삭제", "OFFSET", ["1", "2", "3"]),
    OPT("-a", "현재 세션에서 새 명령을 저장한 것으로 표시(실제 파일 기록 없음)"),
    OPT("-n", "외부 기록 추가 읽기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-r", "기록 파일 읽기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-w", "기록 파일 쓰기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-p", "history expansion 예시 출력", "ARG", ["!!"]),
    OPT("-s", "인수를 하나의 명령 기록 항목으로 추가", "ARG", ["review complete"])
  ]);
  addOptions("date", [
    OPT("-d", "지정한 날짜/시간을 가상 시계로 해석", "STRING", ["yesterday", "tomorrow", "2026-11-29"]),
    OPT("-f", "가상 날짜 파일의 각 줄을 날짜로 해석", "FILE", ["/home/analyst/dates.txt"]),
    OPT("-I", "ISO 8601 날짜 형식으로 출력"), OPT("-R", "RFC 5322 날짜 형식으로 출력"),
    OPT("-r", "가상 파일의 수정 시각 사용", "FILE", ["/var/log/auth.log"]),
    OPT("-u", "UTC 시간대로 출력"), OPT("-s", "시스템 시각 설정 요청(읽기 전용 정책으로 실행 거부)", "STRING", ["2026-11-30 09:30:00"])
  ]);
  addOptions("uname", [OPT("-p", "프로세서 종류 표시(샘플)") , OPT("-i", "하드웨어 플랫폼 표시(샘플)")]);
  addOptions("whois", [OPT("--verbose", "조회 단계 상세 설명"), OPT("--no-recursion", "등록기관에서 등록대행자로의 재귀 조회 생략")]);
  addOptions("curl", [OPT("-d", "합성 요청 데이터 지정(전송하지 않음)", "DATA", ["q=training"])]);

  // whois -I는 주요 필드 요약이 아니라 IANA referral 흐름을 뜻한다.
  const whoisI = (OPTION_CATALOG.whois || []).find(item => item.flags.includes("-I"));
  if (whoisI) whoisI.description = "IANA WHOIS에 먼저 조회한 뒤 권한 있는 서버 referral을 따르는 동작(가상 설명)";

  // nslookup의 전통적인 -type=AAAA / -timeout=5 표기와 date의 +FORMAT 토큰을 보정한다.
  parseCommandOptions = function (command, rawArgs) {
    let args = [...rawArgs];
    if (command === "nslookup") {
      const expanded = [];
      for (const item of args) {
        const match = /^-(type|timeout|retry|port)=(.+)$/i.exec(item);
        if (match) expanded.push(`-${match[1].toLowerCase()}`, match[2]);
        else expanded.push(item);
      }
      args = expanded;
    }
    if (command === "date") {
      const formats = args.filter(item => item.startsWith("+") && item.length > 1);
      args = args.filter(item => !(item.startsWith("+") && item.length > 1));
      const parsed = originalParser(command, args);
      parsed.positionals.push(...formats);
      return parsed;
    }
    return originalParser(command, args);
  };

  formatCommandHelp = function (command) {
    const defs = OPTION_CATALOG[command] || [];
    const usage = {
      nmap: "nmap [SCAN TYPE] [OPTIONS] TARGET",
      ip: "ip [OPTIONS] OBJECT { COMMAND | help }",
      ss: "ss [OPTIONS] [FILTER]",
      netstat: "netstat [OPTIONS]",
      ping: "ping [OPTIONS] DESTINATION",
      traceroute: "traceroute [OPTIONS] DESTINATION",
      dig: "dig [@SERVER] NAME [TYPE] [QUERY OPTIONS]",
      curl: "curl [OPTIONS] URL",
      journalctl: "journalctl [OPTIONS]",
      grep: "grep [OPTIONS] PATTERN FILE",
      whois: "whois [OPTIONS] OBJECT",
      ps: "ps [OPTIONS]",
      lsof: "lsof [OPTIONS]",
      systemctl: "systemctl [OPTIONS] COMMAND [UNIT]",
      date: "date [OPTIONS] [+FORMAT]",
      history: "history [OPTIONS]"
    }[command] || `${command} [OPTIONS] [ARGUMENTS]`;
    const lines = [
      `${command.toUpperCase()} — HACKHUB LAB v11`,
      `Usage: ${usage}`,
      "지원 범위: 아래에 표시된 옵션만 구현되어 있습니다. 실제 프로그램의 전체 옵션 목록은 아닙니다.",
      "환경: SYNTHETIC FIXTURE · NETWORK DISABLED · READ ONLY",
      ""
    ];
    if (!defs.length) {
      if (command === "fail2ban-client") {
        lines.push("지원 하위 명령:", "  status [jail]   등록된 훈련 jail의 차단 통계 표시", "  ping            로컬 합성 서버 응답 확인", "  version         시뮬레이터 호환 버전 표시", "", "읽기 전용 제한: banip, unbanip, set, reload, start, stop 등의 상태 변경 하위 명령은 실행하지 않습니다.", "허용된 훈련 jail: sshd, nginx-auth", "[SIMULATION] 실제 Fail2Ban 서버나 방화벽은 조회·변경하지 않습니다.");
        return lines;
      }
      lines.push("이름이 HACKHUB 전용이거나 개별 옵션 사전이 아직 없습니다.", "help를 입력해 현재 학습 경로의 명령을 확인하세요.");
      return lines;
    }
    const width = Math.max(...defs.map(item => item.flags.join(", ").length), 12);
    for (const item of defs) lines.push(`  ${item.flags.join(", ").padEnd(width)}${item.value ? (item.optionalValue ? ` [=${item.value}]` : ` <${item.value}>`) : ""}  ${item.description}`);
    const notes = {
      nmap: ["-O는 OS 탐지, -sV는 서비스/버전 탐지입니다.", "-A는 OS·버전·기본 스크립트·traceroute를 묶으며 -p-를 의미하지 않습니다.", "-sn은 포트 스캔 없이 호스트 검색, -Pn은 호스트 검색 생략입니다."],
      ip: ["a/addr/address는 address 객체 별칭이며 -a/--all은 별도의 전역 옵션입니다.", "-c[=always|auto|never]는 색상 출력이며 JSON(-j)에서는 무시됩니다.", "-p/--pretty는 -j/--json 출력에 들여쓰기를 적용합니다.", "-br/--brief는 addr/link/neigh 일부 show 명령에서 지원됩니다."],
      ss: ["옵션 없는 ss는 listening이 아닌 열린 소켓 위주로 표시합니다.", "-l은 listening만, -a는 listening과 non-listening 모두 표시합니다."],
      curl: ["-I는 실제 HEAD 동작이며 응답 본문을 받지 않습니다.", "-X HEAD는 메서드 문자열만 바꾸므로 -I와 동일하지 않습니다.", "curl은 헤더 누락을 자동으로 'MISSING'이라고 분석하지 않습니다."],
      journalctl: ["-p warning은 warning 및 더 높은 우선순위(emerg~warning)를 포함합니다.", "-p FROM..TO는 두 경계를 포함하는 우선순위 범위입니다."],
      grep: ["-c는 일치한 줄 수입니다. 일치 문자열의 총 개수가 아닙니다.", "-F는 고정 문자열, -E는 확장 정규식, 기본은 기본 정규식(BRE)입니다."],
      whois: ["Debian whois의 -I는 IANA referral 조회를 뜻합니다. 요약 출력이 아닙니다."],
      ping: ["-c가 없으면 일반 ping은 중단 전까지 계속됩니다. 이 시뮬레이터는 제한된 응답 미리보기만 표시합니다."]
    }[command] || [];
    if (notes.length) lines.push("", "[SEMANTICS]");
    notes.forEach(note => lines.push(`  • ${note}`));
    lines.push("", "이 출력은 로컬 합성 데이터의 규칙을 재현합니다. 실제 운영체제/프로그램을 실행하지 않습니다.");
    return lines;
  };

  function parsedCommand(command, rawArgs) {
    const parsed = parseCommandOptions(command, rawArgs);
    if (parsed.errors.length) return { error: parsed.errors };
    const options = parsed.values || {};
    const flags = new Set((parsed.options || []).map(item => item.flag));
    return { parsed, options, flags, args: parsed.positionals || [] };
  }
  function validateNumeric(value, label, min, max, allowFloat = false) {
    const n = allowFloat ? Number.parseFloat(value) : Number(value);
    if (!Number.isFinite(n) || (!allowFloat && !Number.isInteger(n)) || n < min || n > max) return `${label} 값은 ${min}~${max}${allowFloat ? "(실수 가능)" : "(정수)"} 범위여야 합니다.`;
    return null;
  }
  function onlyTarget(args, command, required = true) {
    const targets = args.filter(item => !item.startsWith("+") && item !== "--");
    if (!targets.length && !required) return { target: LAB_HOST };
    if (targets.length !== 1) return { error: `${command}: 대상 인수는 정확히 하나가 필요합니다. 사용법: help ${command}` };
    if (!VALID_HOSTS.has(targets[0])) return { error: `${command}: 허용되지 않은 대상 '${targets[0]}'. 이 시뮬레이터는 ${LAB_HOST} fixture만 지원합니다.` };
    return { target: targets[0] === "local" || targets[0] === "localhost" ? LAB_HOST : targets[0] };
  }
  function linesResult(rows, opts = {}) {
    return { lines: rows, error: Boolean(opts.error) };
  }
  function humanBytes(bytes, base = 1024) {
    if (bytes < base) return `${bytes}B`;
    const units = base === 1000 ? ["B", "kB", "MB", "GB", "TB"] : ["B", "KiB", "MiB", "GiB", "TiB"];
    let value = bytes, index = 0;
    while (value >= base && index < units.length - 1) { value /= base; index++; }
    return `${value.toFixed(value >= 10 ? 0 : 1)}${units[index]}`;
  }

  const NMAP_FIXTURE = [
    { port: 22, proto: "tcp", state: "open", service: "ssh", version: "OpenSSH 9.2 (sample)", reason: "syn-ack", rstWindow: 4096, rank: 1 },
    { port: 80, proto: "tcp", state: "open", service: "http", version: "nginx 1.24 (sample)", reason: "syn-ack", rstWindow: 2048, rank: 2 },
    { port: 443, proto: "tcp", state: "open", service: "https", version: "nginx 1.24 (sample)", reason: "syn-ack", rstWindow: 1024, rank: 3 },
    { port: 3306, proto: "tcp", state: "filtered", service: "mysql", version: "", reason: "no-response", rstWindow: null, rank: 4 },
    { port: 8080, proto: "tcp", state: "closed", service: "http-proxy", version: "", reason: "reset", rstWindow: 0, rank: 5 },
    { port: 25, proto: "tcp", state: "closed", service: "smtp", version: "", reason: "reset", rstWindow: 0, rank: 6 },
    { port: 53, proto: "udp", state: "open|filtered", service: "domain", version: "", reason: "no-response", rank: 1 }
  ];

  function runNmap(rawArgs, white) {
    const p = parsedCommand("nmap", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help nmap"]);
    const { args, flags, options } = p;
    if (flags.has("-V")) return ok(["Nmap version 7.99 (HACKHUB LAB compatibility profile)"]);
    if (flags.has("-n") && flags.has("-R")) return fail(["nmap: -n(이름 해석 비활성화)과 -R(이름 해석 강제)은 함께 사용할 수 없습니다."]);
    if (flags.has("-4") && flags.has("-6")) return fail(["nmap: -4와 -6은 동시에 선택할 수 없습니다."]);
    const scanModes = ["-sS", "-sT", "-sU", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX", "-sO"].filter(flag => flags.has(flag));
    const tcpModes = scanModes.filter(flag => flag !== "-sU");
    if (tcpModes.length > 1 || (scanModes.includes("-sO") && scanModes.length > 1)) return fail([`nmap: incompatible scan combination: ${scanModes.join(", ")}`]);
    if (flags.has("-sL") && flags.has("-sn")) return fail(["nmap: -sL과 -sn은 서로 다른 호스트 검색 모드이므로 동시에 지정하지 마세요."]);
    if (flags.has("-sn") && flags.has("-Pn")) return fail(["nmap: -sn(호스트 검색만)과 -Pn(호스트 검색 생략)은 함께 사용하지 마세요."]);
    if (flags.has("-p") && flags.has("-p-")) return fail(["nmap: -p PORTS와 -p-는 동시에 사용할 수 없습니다."]);
    if (flags.has("-p") && (flags.has("-F") || flags.has("--top-ports"))) return fail(["nmap: 이 학습 엔진에서는 -p, -F, --top-ports 중 하나의 포트 선택 방식을 사용하세요."]);
    if (flags.has("-F") && flags.has("--top-ports")) return fail(["nmap: -F와 --top-ports는 동시에 선택할 수 없습니다."]);
    if (flags.has("-A") && (flags.has("-sC") || flags.has("-sV") || flags.has("-O"))) {
      // -A는 해당 기능을 이미 포함하므로 중복 옵션은 허용하되 중복 출력하지 않는다.
    }
    if (flags.has("--version-light") && flags.has("--version-all")) return fail(["nmap: --version-light와 --version-all은 함께 사용할 수 없습니다."]);
    if (flags.has("--version-intensity")) {
      const err = validateNumeric(options["--version-intensity"], "--version-intensity", 0, 9);
      if (err) return fail([`nmap: ${err}`]);
    }
    if (flags.has("-T")) {
      const err = validateNumeric(options["-T"], "-T", 0, 5);
      if (err) return fail([`nmap: ${err}`]);
    }
    for (const key of ["--top-ports", "--max-os-tries", "--max-retries"]) {
      if (flags.has(key)) {
        const err = validateNumeric(options[key], key, 1, key === "--top-ports" ? 65535 : 10);
        if (err) return fail([`nmap: ${err}`]);
      }
    }
    for (const key of ["--min-rate", "--max-rate"]) {
      if (flags.has(key)) { const err = validateNumeric(options[key], key, 1, 1000000); if (err) return fail([`nmap: ${err}`]); }
    }
    for (const key of ["--host-timeout", "--scan-delay", "--max-scan-delay", "--stats-every"]) {
      if (flags.has(key) && !/^\d+(?:ms|s|m|h)$/.test(String(options[key]))) return fail([`nmap: ${key} 값은 10ms, 5s, 1m처럼 지정해야 합니다.`]);
    }
    if (flags.has("--min-rate") && flags.has("--max-rate") && Number(options["--min-rate"]) > Number(options["--max-rate"])) return fail(["nmap: --min-rate는 --max-rate보다 클 수 없습니다."]);
    const targetInfo = onlyTarget(args, "nmap", true);
    if (targetInfo.error) return fail([targetInfo.error, "예시: nmap -sV -p 22,80,443 training-target.local"]);
    const target = targetInfo.target;
    if (white && !state.assessment.scopeApproved) return fail(["화이트햇 절차: 먼저 scope-check --target training-target.local --approval approved를 완료하세요."]);

    if (flags.has("-sL")) return ok([
      "Starting Nmap list scan (HACKHUB SIMULATION)",
      `Nmap target list: ${target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP})`,
      "Host status: not determined by list scan",
      "Port scan: not performed by -sL",
      "Name resolution: disabled by -n (if selected); otherwise not performed in this browser fixture",
      "[SIMULATION] Target enumeration only. No packet or DNS request was sent."
    ]);
    if (flags.has("-sn")) return ok([
      "Starting Nmap host discovery (HACKHUB SIMULATION)",
      `Nmap report for ${target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP})`,
      "Host status: up (synthetic discovery fixture)",
      "Port scan: disabled by -sn",
      "[SIMULATION] No port table is generated and no packets were sent."
    ]);

    const selectedScan = scanModes[0] || "default";
    if (selectedScan === "-sO") {
      const allProtocols = [{ number: 1, name: "icmp", state: "supported" }, { number: 6, name: "tcp", state: "supported" }, { number: 17, name: "udp", state: "supported" }, { number: 47, name: "gre", state: "not-observed" }];
      const requested = String(options["-p"] || "1,6,17,47").split(",");
      const wanted = new Set();
      for (const item of requested) {
        const range = /^(\d+)-(\d+)$/.exec(item);
        if (range) { const lo = Number(range[1]), hi = Number(range[2]); if (lo < 0 || hi > 255 || lo > hi) return fail(["nmap -sO: protocol range must be 0-255"]); for (let n = lo; n <= hi; n++) wanted.add(n); }
        else if (/^\d+$/.test(item) && Number(item) <= 255) wanted.add(Number(item));
        else return fail(["nmap -sO: use protocol numbers 0-255 with -p"]);
      }
      const protocols = allProtocols.filter(row => wanted.has(row.number));
      const lines = ["Starting Nmap IP protocol scan (HACKHUB SIMULATION)", `Nmap report for ${target}`, "PROTO  STATE          NAME", ...protocols.map(row => `${String(row.number).padEnd(6)} ${row.state.padEnd(14)} ${row.name}`), "[SIMULATION] IP protocol records only; no TCP/UDP port table and no packets sent."];
      return ok(lines);
    }

    const udpMode = selectedScan === "-sU";
    const mixedTcpUdp = scanModes.includes("-sU") && scanModes.some(mode => mode !== "-sU");
    const selectedProtocols = mixedTcpUdp ? new Set(["tcp", "udp"]) : new Set([udpMode ? "udp" : "tcp"]);
    const portSpec = flags.has("-p-") ? "1-65535" : options["-p"] || null;
    let chosen;
    if (portSpec) {
      const wanted = new Set();
      let currentProto = udpMode ? "udp" : "tcp";
      let hasProtocolQualifier = false;
      for (const rawPart of String(portSpec).split(",")) {
        const part = rawPart.trim();
        const prefix = /^(T|U):/i.exec(part);
        if (prefix) { currentProto = prefix[1].toUpperCase() === "U" ? "udp" : "tcp"; hasProtocolQualifier = true; }
        const protos = prefix || hasProtocolQualifier ? [currentProto] : mixedTcpUdp ? ["tcp", "udp"] : [currentProto];
        const spec = prefix ? part.slice(prefix[0].length) : part;
        const servicePorts = { ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, dns: 53, http: 80, pop3: 110, imap: 143, https: 443, mysql: 3306 };
        const isNumber = /^\d+$/.test(spec);
        if (isNumber || Object.prototype.hasOwnProperty.call(servicePorts, spec.toLowerCase())) {
          const n = isNumber ? Number(spec) : servicePorts[spec.toLowerCase()];
          if (n < 0 || n > 65535) return fail([`nmap: port range error ${part} (0-65535)`]);
          protos.forEach(proto => wanted.add(`${proto}:${n}`));
        } else if (/^\d*-\d*$/.test(spec) && spec.includes("-")) {
          const [startText, endText] = spec.split("-");
          const a = startText === "" ? 1 : Number(startText);
          const b = endText === "" ? 65535 : Number(endText);
          if (a < 0 || b > 65535 || a > b) return fail([`nmap: port range error ${part} (0-65535)`]);
          protos.forEach(proto => NMAP_FIXTURE.forEach(row => { if (row.proto === proto && row.port >= a && row.port <= b) wanted.add(`${proto}:${row.port}`); }));
        } else if (/[*?]/.test(spec) && /^[a-z*?][a-z0-9*?-]*$/i.test(spec)) {
          const escaped = spec.toLowerCase().replace(/[.+^${}()|[\]\\]/g, "\\        } else if (/^\d+-\d+$/.test(spec)) {
          const [a, b] = spec.split("-").map(Number);
          if (a < 0 || b > 65535 || a > b) return fail([`nmap: port range error ${part} (0-65535)`]);
          protos.forEach(proto => NMAP_FIXTURE.forEach(row => { if (row.proto === proto && row.port >= a && row.port <= b) wanted.add(`${proto}:${row.port}`); }));
        } else return fail([`nmap: 잘못된 포트 지정 '${part}'. 예: -p 80 또는 -p 22,80,443`]);").replace(/\*/g, ".*").replace(/\?/g, ".");
          const matcher = new RegExp(`^${escaped}/*
 * HACKHUB LAB v11 command engine
 * Standards-informed, read-only synthetic fixtures only.
 * No operating-system process, socket, DNS query, HTTP request or file write is executed.
 */
(function () {
  "use strict";

  const originalCore = runSimulatedCommandCore;
  const originalParser = parseCommandOptions;
  const ok = lines => ({ lines: Array.isArray(lines) ? lines : [String(lines)], error: false });
  const fail = lines => ({ lines: Array.isArray(lines) ? lines : [String(lines)], error: true });
  const has = (set, key) => set.has(key);
  const val = (values, key, fallback = undefined) => values[key] === undefined ? fallback : values[key];
  const VALID_HOSTS = new Set([LAB_HOST, "local", "localhost"]);
  const DOC_DATE = new Date(Date.UTC(2026, 10, 30, 0, 30, 0)); // 2026-11-30 09:30 KST

  function addOptions(command, definitions) {
    const existing = OPTION_CATALOG[command] || [];
    for (const definition of definitions) {
      const key = definition.flags.join("|");
      if (!existing.some(item => item.flags.join("|") === key || item.flags.some(flag => definition.flags.includes(flag)))) existing.push(definition);
    }
    OPTION_CATALOG[command] = existing;
  }

  // 추가 지원 범위만 등록한다. 목록은 해당 도구의 전체 옵션 목록을 뜻하지 않는다.
  addOptions("ping", [
    OPT("-I", "출발 인터페이스 또는 주소 지정(가상 표기)", "INTERFACE", ["eth0", "192.0.2.25"]),
    OPT("-t", "IPv4 TTL 지정(가상 표기)", "TTL", ["32", "64", "128"]),
    OPT("-p", "데이터 패딩 패턴 지정(내용은 전송하지 않음)", "PATTERN", ["ff", "00"]),
    OPT("-Q", "QoS/TOS 값 지정(가상 표기)", "TOS", ["0", "0x10", "0x20"]),
    OPT("-S", "소켓 송신 버퍼 크기 지정(가상 표기)", "BYTES", ["4096", "8192"]),
    OPT("-A", "적응형 간격 프로필 표시"),
    OPT("-B", "출발 주소 고정 동작 설명")
  ]);
  addOptions("traceroute", [
    OPT("-f", "첫 TTL/홉 번호 지정", "HOP", ["1", "2", "5"]),
    OPT("-z", "프로브 사이 대기 간격(초) 지정", "SECONDS", ["0.1", "0.5", "1"])
  ]);
  addOptions("grep", [
    OPT("-e", "검색 패턴을 명시적으로 지정", "PATTERN", ["Failed password", "error", "warning"]),
    OPT("-f", "가상 패턴 파일에서 검색 패턴 읽기", "FILE", ["/home/analyst/patterns.txt"]),
    OPT("-x", "전체 줄이 패턴과 일치해야 선택"),
    OPT("-q", "조용한 모드: 출력 없이 종료 상태만 판정"),
    OPT("-m", "최대 일치 줄 수", "COUNT", ["1", "2", "5"]),
    OPT("-s", "파일 접근 오류 메시지 억제")
  ]);
  addOptions("pwd", [OPT("-L", "논리 경로 표시(기본)") , OPT("-P", "물리 경로 표시(가상 파일시스템에는 심볼릭 링크 없음)")]);
  addOptions("history", [
    OPT("-c", "현재 브라우저 세션 명령 기록 삭제"), OPT("-d", "기록 번호 삭제", "OFFSET", ["1", "2", "3"]),
    OPT("-a", "현재 세션에서 새 명령을 저장한 것으로 표시(실제 파일 기록 없음)"),
    OPT("-n", "외부 기록 추가 읽기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-r", "기록 파일 읽기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-w", "기록 파일 쓰기 요청(브라우저 파일 접근은 하지 않음)"),
    OPT("-p", "history expansion 예시 출력", "ARG", ["!!"]),
    OPT("-s", "인수를 하나의 명령 기록 항목으로 추가", "ARG", ["review complete"])
  ]);
  addOptions("date", [
    OPT("-d", "지정한 날짜/시간을 가상 시계로 해석", "STRING", ["yesterday", "tomorrow", "2026-11-29"]),
    OPT("-f", "가상 날짜 파일의 각 줄을 날짜로 해석", "FILE", ["/home/analyst/dates.txt"]),
    OPT("-I", "ISO 8601 날짜 형식으로 출력"), OPT("-R", "RFC 5322 날짜 형식으로 출력"),
    OPT("-r", "가상 파일의 수정 시각 사용", "FILE", ["/var/log/auth.log"]),
    OPT("-u", "UTC 시간대로 출력"), OPT("-s", "시스템 시각 설정 요청(읽기 전용 정책으로 실행 거부)", "STRING", ["2026-11-30 09:30:00"])
  ]);
  addOptions("uname", [OPT("-p", "프로세서 종류 표시(샘플)") , OPT("-i", "하드웨어 플랫폼 표시(샘플)")]);
  addOptions("whois", [OPT("--verbose", "조회 단계 상세 설명"), OPT("--no-recursion", "등록기관에서 등록대행자로의 재귀 조회 생략")]);
  addOptions("curl", [OPT("-d", "합성 요청 데이터 지정(전송하지 않음)", "DATA", ["q=training"])]);

  // whois -I는 주요 필드 요약이 아니라 IANA referral 흐름을 뜻한다.
  const whoisI = (OPTION_CATALOG.whois || []).find(item => item.flags.includes("-I"));
  if (whoisI) whoisI.description = "IANA WHOIS에 먼저 조회한 뒤 권한 있는 서버 referral을 따르는 동작(가상 설명)";

  // nslookup의 전통적인 -type=AAAA / -timeout=5 표기와 date의 +FORMAT 토큰을 보정한다.
  parseCommandOptions = function (command, rawArgs) {
    let args = [...rawArgs];
    if (command === "nslookup") {
      const expanded = [];
      for (const item of args) {
        const match = /^-(type|timeout|retry|port)=(.+)$/i.exec(item);
        if (match) expanded.push(`-${match[1].toLowerCase()}`, match[2]);
        else expanded.push(item);
      }
      args = expanded;
    }
    if (command === "date") {
      const formats = args.filter(item => item.startsWith("+") && item.length > 1);
      args = args.filter(item => !(item.startsWith("+") && item.length > 1));
      const parsed = originalParser(command, args);
      parsed.positionals.push(...formats);
      return parsed;
    }
    return originalParser(command, args);
  };

  formatCommandHelp = function (command) {
    const defs = OPTION_CATALOG[command] || [];
    const usage = {
      nmap: "nmap [SCAN TYPE] [OPTIONS] TARGET",
      ip: "ip [OPTIONS] OBJECT { COMMAND | help }",
      ss: "ss [OPTIONS] [FILTER]",
      netstat: "netstat [OPTIONS]",
      ping: "ping [OPTIONS] DESTINATION",
      traceroute: "traceroute [OPTIONS] DESTINATION",
      dig: "dig [@SERVER] NAME [TYPE] [QUERY OPTIONS]",
      curl: "curl [OPTIONS] URL",
      journalctl: "journalctl [OPTIONS]",
      grep: "grep [OPTIONS] PATTERN FILE",
      whois: "whois [OPTIONS] OBJECT",
      ps: "ps [OPTIONS]",
      lsof: "lsof [OPTIONS]",
      systemctl: "systemctl [OPTIONS] COMMAND [UNIT]",
      date: "date [OPTIONS] [+FORMAT]",
      history: "history [OPTIONS]"
    }[command] || `${command} [OPTIONS] [ARGUMENTS]`;
    const lines = [
      `${command.toUpperCase()} — HACKHUB LAB v11`,
      `Usage: ${usage}`,
      "지원 범위: 아래에 표시된 옵션만 구현되어 있습니다. 실제 프로그램의 전체 옵션 목록은 아닙니다.",
      "환경: SYNTHETIC FIXTURE · NETWORK DISABLED · READ ONLY",
      ""
    ];
    if (!defs.length) {
      if (command === "fail2ban-client") {
        lines.push("지원 하위 명령:", "  status [jail]   등록된 훈련 jail의 차단 통계 표시", "  ping            로컬 합성 서버 응답 확인", "  version         시뮬레이터 호환 버전 표시", "", "읽기 전용 제한: banip, unbanip, set, reload, start, stop 등의 상태 변경 하위 명령은 실행하지 않습니다.", "허용된 훈련 jail: sshd, nginx-auth", "[SIMULATION] 실제 Fail2Ban 서버나 방화벽은 조회·변경하지 않습니다.");
        return lines;
      }
      lines.push("이름이 HACKHUB 전용이거나 개별 옵션 사전이 아직 없습니다.", "help를 입력해 현재 학습 경로의 명령을 확인하세요.");
      return lines;
    }
    const width = Math.max(...defs.map(item => item.flags.join(", ").length), 12);
    for (const item of defs) lines.push(`  ${item.flags.join(", ").padEnd(width)}${item.value ? (item.optionalValue ? ` [=${item.value}]` : ` <${item.value}>`) : ""}  ${item.description}`);
    const notes = {
      nmap: ["-O는 OS 탐지, -sV는 서비스/버전 탐지입니다.", "-A는 OS·버전·기본 스크립트·traceroute를 묶으며 -p-를 의미하지 않습니다.", "-sn은 포트 스캔 없이 호스트 검색, -Pn은 호스트 검색 생략입니다."],
      ip: ["a/addr/address는 address 객체 별칭이며 -a/--all은 별도의 전역 옵션입니다.", "-c[=always|auto|never]는 색상 출력이며 JSON(-j)에서는 무시됩니다.", "-p/--pretty는 -j/--json 출력에 들여쓰기를 적용합니다.", "-br/--brief는 addr/link/neigh 일부 show 명령에서 지원됩니다."],
      ss: ["옵션 없는 ss는 listening이 아닌 열린 소켓 위주로 표시합니다.", "-l은 listening만, -a는 listening과 non-listening 모두 표시합니다."],
      curl: ["-I는 실제 HEAD 동작이며 응답 본문을 받지 않습니다.", "-X HEAD는 메서드 문자열만 바꾸므로 -I와 동일하지 않습니다.", "curl은 헤더 누락을 자동으로 'MISSING'이라고 분석하지 않습니다."],
      journalctl: ["-p warning은 warning 및 더 높은 우선순위(emerg~warning)를 포함합니다.", "-p FROM..TO는 두 경계를 포함하는 우선순위 범위입니다."],
      grep: ["-c는 일치한 줄 수입니다. 일치 문자열의 총 개수가 아닙니다.", "-F는 고정 문자열, -E는 확장 정규식, 기본은 기본 정규식(BRE)입니다."],
      whois: ["Debian whois의 -I는 IANA referral 조회를 뜻합니다. 요약 출력이 아닙니다."],
      ping: ["-c가 없으면 일반 ping은 중단 전까지 계속됩니다. 이 시뮬레이터는 제한된 응답 미리보기만 표시합니다."]
    }[command] || [];
    if (notes.length) lines.push("", "[SEMANTICS]");
    notes.forEach(note => lines.push(`  • ${note}`));
    lines.push("", "이 출력은 로컬 합성 데이터의 규칙을 재현합니다. 실제 운영체제/프로그램을 실행하지 않습니다.");
    return lines;
  };

  function parsedCommand(command, rawArgs) {
    const parsed = parseCommandOptions(command, rawArgs);
    if (parsed.errors.length) return { error: parsed.errors };
    const options = parsed.values || {};
    const flags = new Set((parsed.options || []).map(item => item.flag));
    return { parsed, options, flags, args: parsed.positionals || [] };
  }
  function validateNumeric(value, label, min, max, allowFloat = false) {
    const n = allowFloat ? Number.parseFloat(value) : Number(value);
    if (!Number.isFinite(n) || (!allowFloat && !Number.isInteger(n)) || n < min || n > max) return `${label} 값은 ${min}~${max}${allowFloat ? "(실수 가능)" : "(정수)"} 범위여야 합니다.`;
    return null;
  }
  function onlyTarget(args, command, required = true) {
    const targets = args.filter(item => !item.startsWith("+") && item !== "--");
    if (!targets.length && !required) return { target: LAB_HOST };
    if (targets.length !== 1) return { error: `${command}: 대상 인수는 정확히 하나가 필요합니다. 사용법: help ${command}` };
    if (!VALID_HOSTS.has(targets[0])) return { error: `${command}: 허용되지 않은 대상 '${targets[0]}'. 이 시뮬레이터는 ${LAB_HOST} fixture만 지원합니다.` };
    return { target: targets[0] === "local" || targets[0] === "localhost" ? LAB_HOST : targets[0] };
  }
  function linesResult(rows, opts = {}) {
    return { lines: rows, error: Boolean(opts.error) };
  }
  function humanBytes(bytes, base = 1024) {
    if (bytes < base) return `${bytes}B`;
    const units = base === 1000 ? ["B", "kB", "MB", "GB", "TB"] : ["B", "KiB", "MiB", "GiB", "TiB"];
    let value = bytes, index = 0;
    while (value >= base && index < units.length - 1) { value /= base; index++; }
    return `${value.toFixed(value >= 10 ? 0 : 1)}${units[index]}`;
  }

  const NMAP_FIXTURE = [
    { port: 22, proto: "tcp", state: "open", service: "ssh", version: "OpenSSH 9.2 (sample)", reason: "syn-ack", rstWindow: 4096, rank: 1 },
    { port: 80, proto: "tcp", state: "open", service: "http", version: "nginx 1.24 (sample)", reason: "syn-ack", rstWindow: 2048, rank: 2 },
    { port: 443, proto: "tcp", state: "open", service: "https", version: "nginx 1.24 (sample)", reason: "syn-ack", rstWindow: 1024, rank: 3 },
    { port: 3306, proto: "tcp", state: "filtered", service: "mysql", version: "", reason: "no-response", rstWindow: null, rank: 4 },
    { port: 8080, proto: "tcp", state: "closed", service: "http-proxy", version: "", reason: "reset", rstWindow: 0, rank: 5 },
    { port: 25, proto: "tcp", state: "closed", service: "smtp", version: "", reason: "reset", rstWindow: 0, rank: 6 },
    { port: 53, proto: "udp", state: "open|filtered", service: "domain", version: "", reason: "no-response", rank: 1 }
  ];

  function runNmap(rawArgs, white) {
    const p = parsedCommand("nmap", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help nmap"]);
    const { args, flags, options } = p;
    if (flags.has("-V")) return ok(["Nmap version 7.99 (HACKHUB LAB compatibility profile)"]);
    if (flags.has("-n") && flags.has("-R")) return fail(["nmap: -n(이름 해석 비활성화)과 -R(이름 해석 강제)은 함께 사용할 수 없습니다."]);
    if (flags.has("-4") && flags.has("-6")) return fail(["nmap: -4와 -6은 동시에 선택할 수 없습니다."]);
    const scanModes = ["-sS", "-sT", "-sU", "-sA", "-sW", "-sM", "-sN", "-sF", "-sX", "-sO"].filter(flag => flags.has(flag));
    const tcpModes = scanModes.filter(flag => flag !== "-sU");
    if (tcpModes.length > 1 || (scanModes.includes("-sO") && scanModes.length > 1)) return fail([`nmap: incompatible scan combination: ${scanModes.join(", ")}`]);
    if (flags.has("-sL") && flags.has("-sn")) return fail(["nmap: -sL과 -sn은 서로 다른 호스트 검색 모드이므로 동시에 지정하지 마세요."]);
    if (flags.has("-sn") && flags.has("-Pn")) return fail(["nmap: -sn(호스트 검색만)과 -Pn(호스트 검색 생략)은 함께 사용하지 마세요."]);
    if (flags.has("-p") && flags.has("-p-")) return fail(["nmap: -p PORTS와 -p-는 동시에 사용할 수 없습니다."]);
    if (flags.has("-p") && (flags.has("-F") || flags.has("--top-ports"))) return fail(["nmap: 이 학습 엔진에서는 -p, -F, --top-ports 중 하나의 포트 선택 방식을 사용하세요."]);
    if (flags.has("-F") && flags.has("--top-ports")) return fail(["nmap: -F와 --top-ports는 동시에 선택할 수 없습니다."]);
    if (flags.has("-A") && (flags.has("-sC") || flags.has("-sV") || flags.has("-O"))) {
      // -A는 해당 기능을 이미 포함하므로 중복 옵션은 허용하되 중복 출력하지 않는다.
    }
    if (flags.has("--version-light") && flags.has("--version-all")) return fail(["nmap: --version-light와 --version-all은 함께 사용할 수 없습니다."]);
    if (flags.has("--version-intensity")) {
      const err = validateNumeric(options["--version-intensity"], "--version-intensity", 0, 9);
      if (err) return fail([`nmap: ${err}`]);
    }
    if (flags.has("-T")) {
      const err = validateNumeric(options["-T"], "-T", 0, 5);
      if (err) return fail([`nmap: ${err}`]);
    }
    for (const key of ["--top-ports", "--max-os-tries", "--max-retries"]) {
      if (flags.has(key)) {
        const err = validateNumeric(options[key], key, 1, key === "--top-ports" ? 65535 : 10);
        if (err) return fail([`nmap: ${err}`]);
      }
    }
    for (const key of ["--min-rate", "--max-rate"]) {
      if (flags.has(key)) { const err = validateNumeric(options[key], key, 1, 1000000); if (err) return fail([`nmap: ${err}`]); }
    }
    for (const key of ["--host-timeout", "--scan-delay", "--max-scan-delay", "--stats-every"]) {
      if (flags.has(key) && !/^\d+(?:ms|s|m|h)$/.test(String(options[key]))) return fail([`nmap: ${key} 값은 10ms, 5s, 1m처럼 지정해야 합니다.`]);
    }
    if (flags.has("--min-rate") && flags.has("--max-rate") && Number(options["--min-rate"]) > Number(options["--max-rate"])) return fail(["nmap: --min-rate는 --max-rate보다 클 수 없습니다."]);
    const targetInfo = onlyTarget(args, "nmap", true);
    if (targetInfo.error) return fail([targetInfo.error, "예시: nmap -sV -p 22,80,443 training-target.local"]);
    const target = targetInfo.target;
    if (white && !state.assessment.scopeApproved) return fail(["화이트햇 절차: 먼저 scope-check --target training-target.local --approval approved를 완료하세요."]);

    if (flags.has("-sL")) return ok([
      "Starting Nmap list scan (HACKHUB SIMULATION)",
      `Nmap target list: ${target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP})`,
      "Host status: not determined by list scan",
      "Port scan: not performed by -sL",
      "Name resolution: disabled by -n (if selected); otherwise not performed in this browser fixture",
      "[SIMULATION] Target enumeration only. No packet or DNS request was sent."
    ]);
    if (flags.has("-sn")) return ok([
      "Starting Nmap host discovery (HACKHUB SIMULATION)",
      `Nmap report for ${target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP})`,
      "Host status: up (synthetic discovery fixture)",
      "Port scan: disabled by -sn",
      "[SIMULATION] No port table is generated and no packets were sent."
    ]);

    const selectedScan = scanModes[0] || "default";
    if (selectedScan === "-sO") {
      const allProtocols = [{ number: 1, name: "icmp", state: "supported" }, { number: 6, name: "tcp", state: "supported" }, { number: 17, name: "udp", state: "supported" }, { number: 47, name: "gre", state: "not-observed" }];
      const requested = String(options["-p"] || "1,6,17,47").split(",");
      const wanted = new Set();
      for (const item of requested) {
        const range = /^(\d+)-(\d+)$/.exec(item);
        if (range) { const lo = Number(range[1]), hi = Number(range[2]); if (lo < 0 || hi > 255 || lo > hi) return fail(["nmap -sO: protocol range must be 0-255"]); for (let n = lo; n <= hi; n++) wanted.add(n); }
        else if (/^\d+$/.test(item) && Number(item) <= 255) wanted.add(Number(item));
        else return fail(["nmap -sO: use protocol numbers 0-255 with -p"]);
      }
      const protocols = allProtocols.filter(row => wanted.has(row.number));
      const lines = ["Starting Nmap IP protocol scan (HACKHUB SIMULATION)", `Nmap report for ${target}`, "PROTO  STATE          NAME", ...protocols.map(row => `${String(row.number).padEnd(6)} ${row.state.padEnd(14)} ${row.name}`), "[SIMULATION] IP protocol records only; no TCP/UDP port table and no packets sent."];
      return ok(lines);
    }

    const udpMode = selectedScan === "-sU";
    const mixedTcpUdp = scanModes.includes("-sU") && scanModes.some(mode => mode !== "-sU");
    const selectedProtocols = mixedTcpUdp ? new Set(["tcp", "udp"]) : new Set([udpMode ? "udp" : "tcp"]);
    const portSpec = flags.has("-p-") ? "1-65535" : options["-p"] || null;
    let chosen;
    if (portSpec) {
      const wanted = new Set();
      let currentProto = udpMode ? "udp" : "tcp";
      let hasProtocolQualifier = false;
      for (const rawPart of String(portSpec).split(",")) {
        const part = rawPart.trim();
        const prefix = /^(T|U):/i.exec(part);
        if (prefix) { currentProto = prefix[1].toUpperCase() === "U" ? "udp" : "tcp"; hasProtocolQualifier = true; }
        const protos = prefix || hasProtocolQualifier ? [currentProto] : mixedTcpUdp ? ["tcp", "udp"] : [currentProto];
        const spec = prefix ? part.slice(prefix[0].length) : part;
        const servicePorts = { ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, dns: 53, http: 80, pop3: 110, imap: 143, https: 443, mysql: 3306 };
        const isNumber = /^\d+$/.test(spec);
        if (isNumber || Object.prototype.hasOwnProperty.call(servicePorts, spec.toLowerCase())) {
          const n = isNumber ? Number(spec) : servicePorts[spec.toLowerCase()];
          if (n < 0 || n > 65535) return fail([`nmap: port range error ${part} (0-65535)`]);
          protos.forEach(proto => wanted.add(`${proto}:${n}`));
, "i");
          protos.forEach(proto => NMAP_FIXTURE.forEach(row => { if (row.proto === proto && matcher.test(row.service)) wanted.add(`${proto}:${row.port}`); }));
        } else return fail([`nmap: 잘못된 포트 지정 '${part}'. 예: -p 80, -p 1-1024, -p http*`]);
      }
      chosen = NMAP_FIXTURE.filter(row => wanted.has(`${row.proto}:${row.port}`));
    } else if (flags.has("-F")) {
      chosen = NMAP_FIXTURE.filter(row => row.rank <= 100 && selectedProtocols.has(row.proto));
    } else if (flags.has("--top-ports")) {
      const count = Number(options["--top-ports"]);
      chosen = NMAP_FIXTURE.filter(row => selectedProtocols.has(row.proto) && row.rank <= count);
    } else {
      chosen = NMAP_FIXTURE.filter(row => selectedProtocols.has(row.proto));
    }

    if (options["--exclude-ports"]) {
      const excluded = new Set();
      for (const part of String(options["--exclude-ports"]).split(",")) {
        const item = part.trim();
        const prefix = /^(T|U):/i.exec(item);
        const proto = prefix ? (prefix[1].toUpperCase() === "U" ? "udp" : "tcp") : (udpMode ? "udp" : "tcp");
        const spec = prefix ? item.slice(prefix[0].length) : item;
        if (/^\d+$/.test(spec)) {
          const n = Number(spec); if (n < 1 || n > 65535) return fail([`nmap: 제외 포트 '${item}'는 1~65535 범위여야 합니다.`]);
          excluded.add(`${proto}:${n}`);
        }
, "i");
          NMAP_FIXTURE.forEach(row => { if (row.proto === proto && matcher.test(row.service)) excluded.add(`${proto}:${row.port}`); });
        } else return fail([`nmap: 잘못된 제외 포트 '${item}'`]);
      }
      chosen = chosen.filter(row => !excluded.has(`${row.proto}:${row.port}`));
    }

    // Nmap scan methods have different state semantics. These are synthetic response fixtures, not live probes.
    const ackScan = selectedScan === "-sA";
    const windowScan = selectedScan === "-sW";
    const flagScan = ["-sM", "-sN", "-sF", "-sX"].includes(selectedScan);
    const stateScan = ackScan || windowScan || flagScan;
    if (ackScan) {
      // ACK scan cannot determine open vs closed: an RST means unfiltered.
      chosen = chosen.map(row => ({ ...row, state: row.state === "filtered" ? "filtered" : "unfiltered", version: "" }));
    } else if (windowScan) {
      // Window scan classifies a received RST using the synthetic TCP window field.
      chosen = chosen.map(row => ({
        ...row,
        state: row.state === "filtered" || row.rstWindow === null ? "filtered" : row.rstWindow > 0 ? "open" : "closed",
        version: ""
      }));
    } else if (flagScan) {
      // RFC-style NULL/FIN/Xmas/Maimon sample: silence => open|filtered; RST => closed; ICMP reject => filtered.
      chosen = chosen.map(row => ({
        ...row,
        state: row.state === "filtered" ? "filtered" : row.state === "closed" ? "closed" : "open|filtered",
        version: ""
      }));
    }
    // Nmap presents port rows in numeric order; -r controls probe scheduling, not output sorting.
    chosen.sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto));
    if (flags.has("--open")) chosen = chosen.filter(row => ["open", "open|filtered"].includes(row.state));

    const versionRequested = flags.has("-sV") || flags.has("-A");
    const osRequested = flags.has("-O") || flags.has("-A");
    if (white && versionRequested && !stateScan && !udpMode && chosen.some(row => row.port === 22 || row.port === 80 || row.port === 443)) {
      const explicitHasThree = [22, 80, 443].every(port => chosen.some(row => row.port === port && row.proto === "tcp"));
      if (explicitHasThree) state.assessment.nmapReviewed = true;
    }
    const ip = flags.has("-6") ? "2001:db8::10" : LAB_IP;
    const scanLabel = mixedTcpUdp ? "TCP + UDP combined scan (synthetic fixture)" : ({ "-sS": "TCP SYN scan", "-sT": "TCP connect scan", "-sU": "UDP scan", "-sA": "TCP ACK scan", "-sW": "TCP Window scan", "-sM": "TCP Maimon scan", "-sN": "TCP Null scan", "-sF": "TCP FIN scan", "-sX": "TCP Xmas scan" })[selectedScan] || "default TCP scan";
    const portLabel = portSpec ? `explicit ${portSpec}` : flags.has("-F") ? "fast profile (static sample subset)" : flags.has("--top-ports") ? `top ${options["--top-ports"]} among fixture rank` : "default top-ports profile (only stored fixture rows shown)";
    const lines = [
      "Starting Nmap (HACKHUB LAB v11 · SIMULATION)",
      `Nmap report for ${target} (${ip})`,
      `Scan type: ${scanLabel}`,
      `Options parsed: ${getOptionSummary(p.parsed)}`,
      `Port selection: ${portLabel}`,
      portSpec || flags.has("-F") || flags.has("--top-ports") ? "Fixture coverage: only matching records stored in the local training dataset are displayed; omitted port states are unknown." : "Fixture coverage: compact sample only; this is not Nmap’s complete default top-1000 port database.",
      flags.has("-Pn") ? "Host discovery: skipped by -Pn; requested scan stages remain selected." : "Host discovery: synthetic host-up fixture."
    ];
    if (flags.has("-n")) lines.push("Name resolution: disabled by -n.");
    else if (flags.has("-R")) lines.push(`Name resolution: forced; fixture name=${target} (no DNS lookup).`);
    if (flags.has("-T")) lines.push(`Timing template: T${options["-T"]}; display metadata only, no timing activity.`);
    if (ackScan) lines.push("State interpretation: ACK scan reports unfiltered/filtered reachability; it does not identify open versus closed ports.");
    if (windowScan) lines.push("State interpretation: sample RST window values distinguish open (non-zero) from closed (zero); this fingerprint is OS-dependent.");
    if (flagScan) lines.push("State interpretation: silence is shown as open|filtered, RST as closed, and ICMP rejection as filtered in this RFC-style fixture.");
    if (!chosen.length) lines.push("No records in the local fixture match this port selection. This does not mean all unlisted ports are closed.");
    if (versionRequested) lines.push("PORT     STATE          SERVICE       VERSION");
    else lines.push("PORT     STATE          SERVICE");
    for (const row of chosen) {
      const canVersion = versionRequested && row.state === "open" && !stateScan;
      lines.push(`${String(row.port).padStart(5)}/${row.proto} ${row.state.padEnd(14)} ${row.service.padEnd(13)}${canVersion ? (row.version || "version not identified") : ""}`);
      if (flags.has("--reason")) lines.push(`        reason: ${row.reason} (synthetic fixture reason)`);
    }
    if (osRequested) {
      const hasOpen = chosen.some(row => row.proto === "tcp" && row.state === "open");
      const hasClosed = chosen.some(row => row.proto === "tcp" && row.state === "closed");
      lines.push("OS detection: requested by -O/-A (synthetic estimate only)");
      lines.push(hasOpen && hasClosed ? "OS guess: Linux-like training image; confidence is illustrative, not measured." : "OS guess: inconclusive; fixture does not contain enough open/closed TCP evidence.");
      if (flags.has("--osscan-guess")) lines.push("OS guess mode: additional candidate labels may be shown only where the fixture supports them.");
      if (flags.has("--osscan-limit") && !(hasOpen && hasClosed)) lines.push("--osscan-limit: skipped because fixture evidence is insufficient.");
    }
    if (versionRequested) {
      const intensity = flags.has("--version-light") ? 2 : flags.has("--version-all") ? 9 : Number(options["--version-intensity"] ?? 7);
      lines.push(`Version probe intensity: ${intensity}/9${flags.has("--version-intensity") || flags.has("--version-light") || flags.has("--version-all") ? " (selected profile)" : " (Nmap default)"} · fixture metadata only.`);
    }
    if (flags.has("--version-trace")) lines.push("Version trace: parser selected the fixed service-identification explanation; no probes were sent.");
    if (flags.has("--allports")) lines.push("--allports: version detection is not restricted by the default excluded-port list in this fixture.");
    if (flags.has("--resolve-all")) lines.push("--resolve-all: one stored address exists for this training hostname; no additional resolved addresses are available.");
    if (flags.has("--max-os-tries")) lines.push(`OS detection retry cap: ${options["--max-os-tries"]} (metadata only; no retries performed).`);
    if (flags.has("--max-retries")) lines.push(`Probe retry cap: ${options["--max-retries"]} (metadata only; no probes sent).`);
    if (flags.has("--min-rate") || flags.has("--max-rate")) lines.push(`Rate bounds: min=${options["--min-rate"] || "default"} · max=${options["--max-rate"] || "default"} (display only; no traffic generated).`);
    for (const key of ["--host-timeout", "--scan-delay", "--max-scan-delay"]) if (flags.has(key)) lines.push(`${key}: ${options[key]} (display-only timing parameter; no timer or scan executed).`);

    if ((flags.has("--version-intensity") || flags.has("--version-light") || flags.has("--version-all")) && !versionRequested) lines.push("Version options have no effect without -sV or -A; no VERSION data was generated.");
    if (flags.has("-sC") || flags.has("-A")) lines.push("NSE section: safe static configuration observations only; no NSE scripts or payloads executed.");
    if (flags.has("-A") || flags.has("--traceroute")) lines.push("TRACEROUTE (synthetic): 192.0.2.1 → 198.51.100.1 → 192.0.2.10. No packets sent.");
    if (flags.has("--packet-trace")) lines.push("[SIMULATED TRACE] Example event labels only. No packet was constructed or transmitted.");
    if (flags.has("--osscan-guess") && !osRequested) lines.push("--osscan-guess has no effect without -O or -A.");
    if (flags.has("--stats-every")) lines.push(`Statistics preview interval: ${options["--stats-every"]}; one static summary is shown.`);
    lines.push(flags.has("-r")
      ? "Port scan order: sequential (-r); the output table is numerically sorted."
      : "Port scan order: default randomized scheduling; the output table is numerically sorted.");
    if (flags.has("-v") || flags.has("-vv")) lines.push(`Verbosity: ${flags.has("-vv") ? "level 2" : "level 1"}; ${chosen.length} fixture row(s).`);
    if (flags.has("-d")) lines.push("Debug: option parser and fixture selection completed.");
    lines.push("[SIMULATION] Synthetic local records only. No network, DNS, process, or packet activity occurred.");
    return ok(lines);
  }

  const SOCKETS = [
    { proto: "tcp", family: 4, state: "LISTEN", recv: 0, send: 128, local: "0.0.0.0:22", peer: "0.0.0.0:*", process: "sshd", uid: 0, inode: 10022, mem: "skmem:(r0,w128)", timer: "timer:(on,10sec,0)", internal: "rto:204 rtt:0.4/0.1" },
    { proto: "tcp", family: 4, state: "LISTEN", recv: 0, send: 511, local: "0.0.0.0:80", peer: "0.0.0.0:*", process: "nginx", uid: 33, inode: 10080, mem: "skmem:(r0,w511)", timer: "timer:(on,20sec,0)", internal: "rto:204 rtt:0.3/0.1" },
    { proto: "tcp", family: 4, state: "LISTEN", recv: 0, send: 511, local: "0.0.0.0:443", peer: "0.0.0.0:*", process: "nginx", uid: 33, inode: 10443, mem: "skmem:(r0,w511)", timer: "timer:(on,20sec,0)", internal: "rto:204 rtt:0.3/0.1" },
    { proto: "udp", family: 4, state: "UNCONN", recv: 0, send: 0, local: "127.0.0.1:53", peer: "0.0.0.0:*", process: "dns-cache", uid: 101, inode: 10053, mem: "skmem:(r0,w0)", timer: "", internal: "" },
    { proto: "tcp", family: 4, state: "ESTAB", recv: 0, send: 0, local: "192.0.2.25:52144", peer: "192.0.2.10:443", process: "analyst-client", uid: 1001, inode: 52144, mem: "skmem:(r1024,w4096)", timer: "timer:(keepalive,30sec,0)", internal: "rto:200 rtt:1.2/0.2" },
    { proto: "tcp", family: 6, state: "LISTEN", recv: 0, send: 256, local: "[2001:db8::10]:8443", peer: "[::]:*", process: "api-gateway", uid: 1002, inode: 18443, mem: "skmem:(r0,w256)", timer: "timer:(on,15sec,0)", internal: "rto:204 rtt:0.5/0.1" },
    { proto: "udp", family: 6, state: "UNCONN", recv: 0, send: 0, local: "[::1]:5353", peer: "[::]:*", process: "mdns", uid: 101, inode: 15353, mem: "skmem:(r0,w0)", timer: "", internal: "" },
    { proto: "unix", family: 0, state: "ESTAB", recv: 0, send: 0, local: "@/run/app.sock", peer: "@/run/worker.sock", process: "app-server", uid: 1002, inode: 20001, mem: "skmem:(r256,w256)", timer: "", internal: "" }
  ];

  function runIp(rawArgs, white) {
    const p = parsedCommand("ip", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help ip"]);
    const { args, flags, options } = p;
    if (flags.has("-V")) return ok(["ip utility, iproute2 compatibility profile (HACKHUB v11)"]);
    if (flags.has("-4") && flags.has("-6")) return fail(["ip: -4와 -6은 함께 지정할 수 없습니다."]);
    if (flags.has("-c") && !["always", "auto", "never"].includes(String(options["-c"] || "always"))) return fail(["ip: --color 값은 always, auto, never 중 하나여야 합니다."]);
    // iproute2 ignores --color when JSON output is requested; --pretty only affects JSON.
    // JSON mode suppresses color; pretty-print is a modifier, not a recursive re-parse.
    // --pretty without --json does not trigger a recursive command parse.
    const objectAliases = { a: "address", addr: "address", address: "address", l: "link", link: "link", r: "route", route: "route", n: "neigh", neigh: "neigh", neighbor: "neigh", monitor: "monitor" };
    const objectIndex = args.findIndex(token => Object.prototype.hasOwnProperty.call(objectAliases, token.toLowerCase()));
    if (objectIndex < 0) return fail(["ip [ OPTIONS ] OBJECT { COMMAND | help }", "예: ip a · ip -br addr show · ip -j -p addr show · ip route show"]);
    const object = objectAliases[args[objectIndex].toLowerCase()];
    const action = (args[objectIndex + 1] || "show").toLowerCase();
    if (!["show", "list", "get"].includes(action) && object !== "monitor") return fail([`ip ${object}: 이 학습용 엔진은 show/list 하위 명령만 지원합니다.`, `예: ip ${object} show`]);
    const ns = options["-n"];
    if (ns && !["default", "lab"].includes(String(ns))) return fail([`ip: 네임스페이스 '${ns}'는 fixture에 없습니다. 사용 가능: default, lab`]);
    if (flags.has("-0") && (flags.has("-4") || flags.has("-6") || options["-f"])) return fail(["ip: -0/link family와 inet/inet6 family는 동시에 선택할 수 없습니다."]);
    if (flags.has("-4") && options["-f"] && options["-f"] !== "inet") return fail(["ip: -4와 -f FAMILY 값이 서로 충돌합니다."]);
    if (flags.has("-6") && options["-f"] && options["-f"] !== "inet6") return fail(["ip: -6와 -f FAMILY 값이 서로 충돌합니다."]);
    const family = flags.has("-4") ? "inet" : flags.has("-6") ? "inet6" : flags.has("-0") ? "link" : options["-f"] || "all";
    if (family !== "all" && !["inet", "inet6", "link"].includes(family)) return fail([`ip: 지원되지 않는 주소 계열 '${family}'`]);
    if (white && object === "address" && !ns) state.assessment.networkReviewed = true;
    const statBase = flags.has("-iec") ? 1024 : 1000;
    const prettyStat = bytes => (flags.has("-h") || flags.has("-iec")) ? humanBytes(bytes, statBase) : String(bytes);
    const prefix = ns ? `[netns ${ns}] ` : "";
    const interfaces = [
      { ifindex: 1, ifname: "lo", flags: "<LOOPBACK,UP,LOWER_UP>", mtu: 65536, state: "UNKNOWN", qdisc: "noqueue", addr: [{ family: "inet", local: "127.0.0.1", prefixlen: 8, scope: "host" }, { family: "inet6", local: "::1", prefixlen: 128, scope: "host" }], rx: 1200, tx: 1200, bytesRx: 98304, bytesTx: 98304 },
      { ifindex: 2, ifname: "eth0", flags: "<BROADCAST,MULTICAST,UP,LOWER_UP>", mtu: 1500, state: "UP", qdisc: "fq_codel", addr: [{ family: "inet", local: ns === "lab" ? "198.51.100.25" : "192.0.2.25", prefixlen: 24, scope: "global" }, { family: "inet6", local: "2001:db8::25", prefixlen: 64, scope: "global" }], rx: 18420, tx: 16221, bytesRx: 2457812, bytesTx: 1984200 },
      { ifindex: 3, ifname: "wlan0", flags: "<BROADCAST,MULTICAST>", mtu: 1500, state: "DOWN", qdisc: "noop", addr: [], rx: 0, tx: 0, bytesRx: 0, bytesTx: 0 }
    ];
    if (object === "address") {
      if (args.length > objectIndex + 2) return fail([`ip address ${action}: 이 학습 프로필은 추가 객체 선택자를 지원하지 않습니다: ${args.slice(objectIndex + 2).join(" ")}`]);
      const filteredInterfaces = interfaces.map(item => ({ ...item, addr: item.addr.filter(addr => family === "all" || family === "link" || addr.family === family) }));
      if (family === "link") filteredInterfaces.forEach(item => item.addr = []);
      const displayIp = value => flags.has("-r") ? ({ "192.0.2.25": "analyst-host.training.local", "2001:db8::25": "analyst-v6.training.local", "127.0.0.1": "localhost", "::1": "localhost" }[value] || value) : value;
      const colorMode = options["-c"] || "always";
      const colorEnabled = flags.has("-c") && colorMode !== "never"; // auto is enabled in this virtual terminal.
      const paint = (value, code) => colorEnabled ? `\u001b[${code}m${value}\u001b[0m` : value;
      const stateLabel = value => value === "UP" ? paint(value, "01;32") : value === "DOWN" ? paint(value, "01;31") : paint(value, "33");
      const data = filteredInterfaces.map(item => ({ ifindex: item.ifindex, ifname: item.ifname, flags: item.flags, mtu: item.mtu, qdisc: item.qdisc, operstate: item.state, addr_info: item.addr.map(addr => ({ family: addr.family, local: displayIp(addr.local), prefixlen: addr.prefixlen, scope: addr.scope })) }));
      if (flags.has("-j")) return ok([JSON.stringify(data, null, flags.has("-p") ? 2 : 0)]);
      if (flags.has("-br")) {
        const rows = ["IFACE  STATE    ADDRESS"];
        filteredInterfaces.forEach(item => rows.push(`${item.ifname.padEnd(6)} ${stateLabel(item.state).padEnd(8)} ${item.addr.map(a => `${displayIp(a.local)}/${a.prefixlen}`).join(" ") || "-"}`));
        if (flags.has("-s")) filteredInterfaces.forEach(item => rows.push(`       RX ${item.rx} packets (${prettyStat(item.bytesRx)} bytes) · TX ${item.tx} packets (${prettyStat(item.bytesTx)} bytes)`));
        return ok([prefix + rows[0], ...rows.slice(1), "[SIMULATION] Synthetic interface inventory only."]);
      }
      const lines = [];
      if (flags.has("-iec") && !flags.has("-s")) lines.push("-iec: 인식된 옵션이지만 -s/--stats가 없어 이 출력에는 적용할 통계 단위가 없습니다.");
      const oneLineRows = [];
      filteredInterfaces.forEach(item => {
        lines.push(`${item.ifindex}: ${item.ifname}: ${item.flags} mtu ${item.mtu} qdisc ${item.qdisc} state ${stateLabel(item.state)} group default qlen ${item.ifname === "lo" ? 1000 : 1000}`);
        if (flags.has("-o")) {
          if (item.addr.length) item.addr.forEach(a => oneLineRows.push(`${item.ifindex}: ${item.ifname} ${a.family} ${displayIp(a.local)}/${a.prefixlen} scope ${a.scope}`));
          else oneLineRows.push(`${item.ifindex}: ${item.ifname}: ${item.flags} mtu ${item.mtu} state ${item.state}`);
        } else item.addr.forEach(a => lines.push(`    ${a.family} ${displayIp(a.local)}/${a.prefixlen} scope ${a.scope} ${item.ifname}`));
        if (flags.has("-s")) {
          const stats = [`RX: ${item.rx} packets ${prettyStat(item.bytesRx)} bytes 0 errors 0 dropped 0`, `TX: ${item.tx} packets ${prettyStat(item.bytesTx)} bytes 0 errors 0 dropped 0`];
          if (flags.has("-o")) oneLineRows.push(`${item.ifname} ${stats.join(" · ")}`); else lines.push(...stats.map(row => `    ${row}`));
        }
        if (flags.has("-d")) {
          const detail = `link/ether ${item.ifname === "lo" ? "00:00:00:00:00:00" : "02:00:00:00:00:10"} brd ff:ff:ff:ff:ff:ff`;
          if (flags.has("-o")) oneLineRows.push(`${item.ifname} ${detail}`); else lines.push(`    ${detail}`);
        }
      });
      if (flags.has("-a")) lines.push("-a/--all: all address objects are included; the default address-show fixture already contains every stored interface.");
      if (flags.has("-r")) lines.push("-r/--resolve: local address labels used; no DNS lookup occurs.");
      if (flags.has("-o")) return ok([prefix + oneLineRows.join("\n"), "[SIMULATION] No kernel interface was queried."]);
      return ok([prefix + lines.join("\n"), "[SIMULATION] No kernel interface was queried."]);
    }
    if (object === "link") {
      if (args.length > objectIndex + 2) return fail([`ip link ${action}: 이 학습 프로필은 추가 객체 선택자를 지원하지 않습니다: ${args.slice(objectIndex + 2).join(" ")}`]);
      const data = interfaces.map(item => ({ ifindex: item.ifindex, ifname: item.ifname, flags: item.flags, mtu: item.mtu, operstate: item.state, address: item.ifname === "lo" ? "00:00:00:00:00:00" : "02:00:00:00:00:10" }));
      if (flags.has("-j")) return ok([JSON.stringify(data, null, flags.has("-p") ? 2 : 0)]);
      const colorMode = options["-c"] || "always";
      const colorEnabled = flags.has("-c") && colorMode !== "never";
      const paintState = value => !colorEnabled ? value : value === "UP" ? `\u001b[01;32m${value}\u001b[0m` : value === "DOWN" ? `\u001b[01;31m${value}\u001b[0m` : `\u001b[33m${value}\u001b[0m`;
      if (flags.has("-br")) return ok(["IFACE  STATE    MTU", ...interfaces.map(item => `${item.ifname.padEnd(6)} ${paintState(item.state).padEnd(8)} ${item.mtu}`)]);
      const rows = [];
      interfaces.forEach(item => {
        rows.push(`${item.ifindex}: ${item.ifname}: ${item.flags} mtu ${item.mtu} qdisc ${item.qdisc} state ${paintState(item.state)}`);
        if (flags.has("-s")) rows.push(`    RX: ${item.rx} packets ${prettyStat(item.bytesRx)} bytes 0 errors 0 dropped 0`, `    TX: ${item.tx} packets ${prettyStat(item.bytesTx)} bytes 0 errors 0 dropped 0`);
        if (flags.has("-d")) rows.push(`    link/ether ${item.ifname === "lo" ? "00:00:00:00:00:00" : "02:00:00:00:00:10"} brd ff:ff:ff:ff:ff:ff`);
      });
      if (flags.has("-a")) rows.push("-a/--all: all link objects in the fixture are included.");
      if (flags.has("-r")) rows.push("-r/--resolve: fixture name labels only; no DNS query.");
      return ok(flags.has("-o") ? [rows.join(" ").replace(/\s{2,}/g, " ")] : rows);
    }
    if (object === "route") {
      if (action === "get") {
        const destination = args[objectIndex + 2];
        if (!destination) return fail(["ip route get: 목적지 주소가 필요합니다. 예: ip route get 192.0.2.10"]);
        if (!["192.0.2.10", "2001:db8::10", "192.0.2.25", "2001:db8::25"].includes(destination)) return fail([`ip route get: '${destination}'은 이 훈련 라우팅 표에 없습니다.`]);
        const ipv6 = destination.includes(":");
        if ((ipv6 && family === "inet") || (!ipv6 && family === "inet6")) return fail(["ip route get: 목적지 주소 계열과 -4/-6/-f 선택이 일치하지 않습니다."]);
        const route = ipv6 ? `2001:db8::1 dev eth0 src 2001:db8::25` : `192.0.2.1 dev eth0 src 192.0.2.25`;
        const namedRoute = flags.has("-r") ? route.replace("192.0.2.1", "gateway.training.local").replace("2001:db8::1", "gateway-v6.training.local") : route;
        if (flags.has("-j")) return ok([JSON.stringify({ dst: destination, route: namedRoute, cache: true })]);
        return ok([`${destination} via ${namedRoute} cache`, "[SIMULATION] Route lookup is resolved from the fixed local table; no kernel route lookup occurred."]);
      }
      if (args.length > objectIndex + 2) return fail([`ip route ${action}: 지원하지 않는 추가 인수 '${args.slice(objectIndex + 2).join(" ")}'`]);
      const rows = family === "inet6" ? ["default via 2001:db8::1 dev eth0 metric 100", "2001:db8::/64 dev eth0 proto kernel metric 256"] : ["default via 192.0.2.1 dev eth0 proto static metric 100", "192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.25"];
      if (flags.has("-r")) {
        const resolvedRows = rows.map(line => line.replace("192.0.2.1", "gateway.training.local").replace("2001:db8::1", "gateway-v6.training.local").replace("192.0.2.25", "analyst-host.training.local"));
        if (flags.has("-j")) return ok([JSON.stringify(resolvedRows.map(dst => ({ route: dst, resolved: true })), null, flags.has("-p") ? 2 : 0)]);
        return ok((flags.has("-o") ? [prefix + resolvedRows.join(" ")] : resolvedRows.map(line => prefix + line)).concat("[SIMULATION] Name resolution uses fixture labels only; no DNS lookup occurred."));
      }
      if (flags.has("-j")) return ok([JSON.stringify(rows.map(dst => ({ dst: dst.split(" ")[0], dev: "eth0", protocol: "static" })), null, flags.has("-p") ? 2 : 0)]);
      return ok((flags.has("-o") ? [prefix + rows.join(" ")] : rows.map(line => prefix + line)).concat("[SIMULATION] Synthetic routing fixture."));
    }
    if (object === "neigh") {
      const rows = [{ dst: "192.0.2.1", dev: "eth0", lladdr: "02:00:00:00:00:01", state: "REACHABLE" }, { dst: "192.0.2.53", dev: "eth0", lladdr: "02:00:00:00:00:53", state: "STALE" }];
      if (action === "get") {
        const destination = args[objectIndex + 2], devIndex = args.indexOf("dev", objectIndex + 2), device = devIndex >= 0 ? args[devIndex + 1] : null;
        if (!destination || !device) return fail(["ip neigh get: usage is ip neigh get ADDRESS dev DEVICE"]);
        const entry = rows.find(row => row.dst === destination && row.dev === device);
        if (!entry) return fail(["RTNETLINK answers: No entry (synthetic fixture)"]);
        if (flags.has("-j")) return ok([JSON.stringify(entry, null, flags.has("-p") ? 2 : 0)]);
        return ok([`${entry.dst} dev ${entry.dev} lladdr ${entry.lladdr} ${entry.state}`, "[SIMULATION] One local neighbor fixture; no kernel table queried."]);
      }
      if (flags.has("-j")) return ok([JSON.stringify(rows, null, flags.has("-p") ? 2 : 0)]);
      return ok((flags.has("-br") ? ["ADDRESS DEV STATE", ...rows.map(row => `${row.dst} ${row.dev} ${row.state}`)] : rows.map(row => `${row.dst} dev ${row.dev} lladdr ${row.lladdr} ${row.state}`)).concat("[SIMULATION] Synthetic neighbor table."));
    }
    if (object === "monitor") return ok(["RTNETLINK sample event: eth0 state UP", "[SIMULATION] One stored event only; no live monitoring is performed."]);
    return fail([`ip: ${object} is not implemented in this learning profile.`]);
  }

  function runSockets(command, rawArgs) {
    const p = parsedCommand(command, rawArgs);
    if (p.error) return fail([...p.error, `도움말: help ${command}`]);
    const { flags, args } = p;
    const familyFiltered = rows => rows.filter(row => !flags.has("-4") && !flags.has("-6") || (flags.has("-4") && row.family === 4) || (flags.has("-6") && row.family === 6));
    if (flags.has("-4") && flags.has("-6")) return fail([`${command}: -4와 -6은 동시에 사용할 수 없습니다.`]);
    if (command === "ss" && flags.has("-s")) return ok(["Total: 8 (kernel fixture)", "TCP: 5 (estab 1, closed 0, orphaned 0, timewait 0)", "UDP: 2", "UNIX: 1", "[SIMULATION] Aggregate counts from the fixed socket dataset."]);
    if (command === "netstat") {
      if (flags.has("-r")) return flags.has("-6")
        ? ok(["Kernel IPv6 routing table (SIMULATION)", "Destination             Next Hop              Iface", "::/0                    2001:db8::1           eth0", "2001:db8::/64            ::                    eth0"])
        : ok(["Kernel IP routing table (SIMULATION)", "Destination     Gateway       Genmask         Flags Iface", "default         192.0.2.1     0.0.0.0         UG    eth0", "192.0.2.0       255.255.255.0 0.0.0.0       U     eth0"]);
      if (flags.has("-i")) return ok(["Kernel Interface table (SIMULATION)", "Iface  MTU   RX-OK RX-ERR RX-DRP TX-OK TX-ERR TX-DRP", "lo     65536 1200  0      0      1200  0      0", "eth0   1500  18420 0     0      16221 0      0", `Address family filter: ${flags.has("-4") ? "IPv4" : flags.has("-6") ? "IPv6" : "all"}; link counters are aggregated in this fixture.`]);
      if (flags.has("-g")) return ok(["IPv4/IPv6 Multicast Group Membership (SIMULATION)", "Interface  RefCnt  Group", ...(flags.has("-6") ? ["lo         1       ff02::fb"] : flags.has("-4") ? ["eth0       1       224.0.0.251"] : ["eth0       1       224.0.0.251", "lo         1       ff02::fb"])]);
      if (flags.has("-s")) return ok(["Protocol statistics (SIMULATION)", flags.has("-6") ? "IPv6: InReceives 4200 · InDelivers 4188 · errors 0" : flags.has("-4") ? "IPv4: InReceives 18000 · InDelivers 17980 · errors 0" : "Ip: Forwarding 0 · InReceives 18000 · InDelivers 17980", "TCP: active opens 42 · failed attempts 3 · segments received 1820", "UDP: datagrams received 91 · no socket 2 · errors 0"]);
    }
    let rows = familyFiltered(SOCKETS);
    if (command === "ss" && args.length) {
      for (let pos = 0; pos < args.length;) {
        const token = String(args[pos]).toLowerCase();
        if (token === "state") {
          const stateMap = { established: "ESTAB", estab: "ESTAB", listening: "LISTEN", listen: "LISTEN", unconnected: "UNCONN", unconn: "UNCONN", all: "ALL" };
          const wanted = stateMap[String(args[pos + 1] || "").toLowerCase()];
          if (!wanted) return fail(["ss: unsupported state filter"]);
          if (wanted !== "ALL") rows = rows.filter(row => row.state === wanted);
          pos += 2; continue;
        }
        if (token === "dport" || token === "sport") {
          const operator = args[pos + 1], portMatch = /^:?([0-9]{1,5})$/.exec(String(args[pos + 2] || ""));
          if (!["=", "=="].includes(operator) || !portMatch) return fail(["ss: port filter syntax is dport = :PORT or sport = :PORT"]);
          const field = token === "dport" ? "peer" : "local", port = portMatch[1];
          rows = rows.filter(row => row[field].endsWith(":" + port) || row[field].endsWith(":" + port + "*"));
          pos += 3; continue;
        }
        return fail(["ss: unsupported filter expression: " + args.slice(pos).join(" ")]);
      }
    } else if (command === "netstat" && args.length) {
      return fail(["netstat: unexpected positional arguments: " + args.join(" ")]);
    }
    const protoFlags = ["-t", "-u", "-x", "-w"].filter(flag => flags.has(flag));
    if (protoFlags.length) {
      const protoSet = new Set(protoFlags.map(flag => ({ "-t": "tcp", "-u": "udp", "-x": "unix", "-w": "raw" })[flag]));
      rows = rows.filter(row => protoSet.has(row.proto));
    }
    if (flags.has("-l")) rows = rows.filter(row => row.state === "LISTEN" || (row.proto === "udp" && row.state === "UNCONN"));
    else if (!flags.has("-a")) rows = rows.filter(row => row.state !== "LISTEN");
    if (flags.has("-p") && command === "ss") { /* process column appended below */ }
    const numeric = flags.has("-n");
    const displayAddr = value => {
      if (numeric) return value;
      let shown = value.replace(/:22(?=$|\*)/, ":ssh").replace(/:80(?=$|\*)/, ":http").replace(/:443(?=$|\*)/, ":https").replace(/:53(?=$|\*)/, ":domain");
      if (flags.has("-r")) shown = shown.replace("192.0.2.10", "training-target.local").replace("192.0.2.25", "analyst-host.local").replace("192.0.2.1", "gateway.local");
      return shown;
    };
    if (command === "netstat") {
      const header = "Proto Recv-Q Send-Q Local Address           Foreign Address         State";
      const lines = flags.has("-H") ? [] : [header];
      for (const row of rows) {
        const proto = row.proto === "tcp" ? "tcp" : row.proto === "udp" ? "udp" : row.proto;
        const local = displayAddr(row.local).padEnd(23);
        const peer = displayAddr(row.peer).padEnd(23);
        const process = flags.has("-p") ? ` ${row.process}/${row.proto === "tcp" ? 500 + row.uid : 200 + row.uid}` : "";
        const ext = flags.has("-e") ? ` uid:${row.uid} inode:${row.inode}` : "";
        lines.push(`${proto.padEnd(5)} ${String(row.recv).padEnd(7)} ${String(row.send).padEnd(7)} ${local} ${peer} ${row.state}${process}${ext}`);
      }
      if (flags.has("-c")) lines.push("-c: one snapshot rendered; continuous refresh is not simulated.");
      if (flags.has("-W")) lines.push("-W: wide address fields are not truncated; the stored sample already fits the display width.");
      if (flags.has("-r")) lines.push("-r: host and service labels use local fixture names only; no DNS/service database lookup occurred.");
      if (!rows.length) lines.push("(no matching socket records)");
      return ok(lines.concat("[SIMULATION] Read-only synthetic socket table."));
    }
    const headers = ["Netid", "State", "Recv-Q", "Send-Q", "Local Address:Port", "Peer Address:Port"];
    if (flags.has("-p")) headers.push("Process");
    if (flags.has("-e")) headers.push("UID/Inode");
    if (flags.has("-m")) headers.push("Memory");
    if (flags.has("-o")) headers.push("Timer");
    if (flags.has("-i")) headers.push("TCP-Info");
    const lines = flags.has("-H") ? [] : [headers.join("  ")];
    for (const row of rows) {
      const cols = [row.proto, row.state, row.recv, row.send, displayAddr(row.local), displayAddr(row.peer)];
      if (flags.has("-p")) cols.push(`${row.process} (pid=${row.inode % 1000 + 100})`);
      if (flags.has("-e")) cols.push(`uid:${row.uid} ino:${row.inode}`);
      if (flags.has("-m")) cols.push(row.mem);
      if (flags.has("-o")) cols.push(row.timer || "-");
      if (flags.has("-i")) cols.push(row.internal || "-");
      lines.push(cols.join("  "));
    }
    if (!rows.length) lines.push("(no matching socket records)");
    if (!flags.has("-a") && !flags.has("-l")) lines.push("Default selection: established sockets only; use -a for all sockets or -l for listening sockets.");
    if (flags.has("-O")) lines.push("-O/--oneline: each socket record is kept on one line.");
    if (flags.has("-r")) lines.push("-r: name resolution is represented by service labels in this fixture; no DNS lookup occurred.");
    return ok(lines.concat("[SIMULATION] Read-only synthetic socket table."));
  }

  function runPing(rawArgs) {
    const p = parsedCommand("ping", rawArgs);
    if (p.error) return fail([...p.error, "사용법: ping [OPTIONS] DESTINATION"]);
    const { args, flags, options } = p;
    if (flags.has("-4") && flags.has("-6")) return fail(["ping: -4와 -6은 동시에 사용할 수 없습니다."]);
    const targetInfo = onlyTarget(args, "ping", true);
    if (targetInfo.error) return fail([targetInfo.error]);
    const target = targetInfo.target;
    const count = options["-c"] === undefined ? null : Number(options["-c"]);
    if (count !== null) { const err = validateNumeric(count, "-c", 1, 100); if (err) return fail([`ping: ${err}`]); }
    const size = options["-s"] === undefined ? 56 : Number(options["-s"]);
    const sizeErr = validateNumeric(size, "-s", 0, 65507);
    if (sizeErr) return fail([`ping: ${sizeErr}`]);
    for (const [key, min, max, float] of [["-i", 0.2, 60, true], ["-W", 1, 120, false], ["-w", 1, 3600, false], ["-t", 1, 255, false], ["-S", 1, 4194304, false]]) {
      if (options[key] !== undefined) { const err = validateNumeric(options[key], key, min, max, float); if (err) return fail([`ping: ${err}`]); }
    }
    if (options["-I"] !== undefined && !["eth0", "lo", "192.0.2.25", "127.0.0.1"].includes(String(options["-I"]))) return fail([`ping: -I 값 '${options["-I"]}'은 훈련 인터페이스/주소가 아닙니다. eth0, lo, 192.0.2.25, 127.0.0.1 중 선택하세요.`]);
    if (options["-p"] !== undefined && !/^[0-9a-f]{0,16}$/i.test(String(options["-p"]))) return fail(["ping: -p 패턴은 최대 16자리 16진수 문자열이어야 합니다."]);
    if (options["-Q"] !== undefined) {
      const q = String(options["-Q"]);
      const qValue = /^0x[0-9a-f]{1,2}$/i.test(q) ? parseInt(q.slice(2), 16) : /^\d+$/.test(q) ? Number(q) : NaN;
      if (!Number.isInteger(qValue) || qValue < 0 || qValue > 255) return fail(["ping: -Q TOS/traffic-class 값은 0~255 또는 0x00~0xff이어야 합니다."]);
    }
    const previewCount = count === null ? 4 : count;
    const family = flags.has("-6") ? "IPv6" : "IPv4";
    const address = flags.has("-6") ? "2001:db8::10" : LAB_IP;
    let rows = [`PING ${target} (${address}) (${family}, ${size} data bytes) [SIMULATION]`];
    if (flags.has("-q")) {
      rows = [`--- ${target} ping statistics ---`, `${count === null ? "preview" : count} packets ${count === null ? "(continuous mode preview)" : "requested"}, ${previewCount} synthetic replies, 0% sample loss`, "rtt min/avg/max = 1.0/1.1/1.2 ms (illustrative fixture)"];
    } else {
      for (let i = 1; i <= previewCount; i++) {
        const stamp = flags.has("-D") ? `[1764462600.${String(i * 120000).padStart(6, "0")}] ` : "";
        rows.push(`${stamp}${size + 8} bytes from ${address}: icmp_seq=${i} ttl=${flags.has("-t") ? options["-t"] : 64} time=${(0.9 + i * 0.1).toFixed(1)} ms`);
      }
      if (flags.has("-O")) rows.push("no answer yet for icmp_seq=0 (simulated outstanding-reply indicator)");
      if (count !== null) rows.push(`--- ${target} ping statistics ---`, `${count} packets transmitted, ${Math.min(count, previewCount)} received, ${(count > previewCount ? 100 * (count - previewCount) / count : 0).toFixed(0)}% packet loss (synthetic)`);
      else rows.push("Continuous mode: real ping would continue until interrupted; showing only four stored preview replies here.");
    }
    if (options["-i"] !== undefined) rows.push(`Interval: ${options["-i"]} second(s) (display only).`);
    if (options["-W"] !== undefined) rows.push(`Per-reply timeout: ${options["-W"]} second(s).`);
    if (options["-w"] !== undefined) rows.push(`Overall deadline: ${options["-w"]} second(s).`);
    if (flags.has("-n")) rows.push("Name resolution: disabled (-n); numeric fixture address shown.");
    if (flags.has("-v")) rows.push("Verbose mode: per-reply fixture metadata shown above.");
    if (options["-I"] !== undefined) rows.push(`Interface/source: ${options["-I"]} (synthetic; no interface binding occurred).`);
    if (options["-p"] !== undefined) rows.push(`Padding pattern: ${options["-p"]} (hex fixture; not transmitted).`);
    if (options["-Q"] !== undefined) rows.push(`QoS/TOS: ${options["-Q"]} (traffic-class metadata only; not transmitted).`);
    if (options["-S"] !== undefined) rows.push(`Socket send buffer request: ${options["-S"]} bytes (not applied to a real socket).`);
    if (flags.has("-A")) rows.push("Adaptive interval profile selected (display only)." );
    if (flags.has("-B")) rows.push("Source address would remain bound to selected interface in a real implementation; no binding occurred.");
    rows.push("[SIMULATION] No ICMP packets were sent.");
    return ok(rows);
  }

  const TRACE_HOPS = [
    { ip: "192.0.2.1", name: "gateway.training.local", time: [0.8, 0.9, 0.9] },
    { ip: "198.51.100.1", name: "edge.training.local", time: [1.1, 1.2, 1.1] },
    { ip: "198.51.100.10", name: "transit.training.local", time: [4.2, 4.1, 4.3] },
    { ip: "203.0.113.5", name: "service-edge.training.local", time: [5.8, 5.9, 5.7] },
    { ip: "192.0.2.10", name: LAB_HOST, time: [6.1, 6.0, 6.2] }
  ];
  function runTraceroute(rawArgs) {
    const p = parsedCommand("traceroute", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help traceroute"]);
    const { args, flags, options } = p;
    if (flags.has("-4") && flags.has("-6")) return fail(["traceroute: -4와 -6은 동시에 사용할 수 없습니다."]);
    const modes = ["-I", "-T", "-U"].filter(key => flags.has(key));
    if (modes.length > 1) return fail(["traceroute: -I, -T, -U 중 전송 방식은 하나만 선택하세요."]);
    const targetInfo = onlyTarget(args, "traceroute", true);
    if (targetInfo.error) return fail([targetInfo.error]);
    const first = Number(options["-f"] || 1);
    const max = Number(options["-m"] || 30);
    const probes = Number(options["-q"] || 3);
    for (const [value, label, min, maxValue] of [[first, "-f", 1, 30], [max, "-m", 1, 30], [probes, "-q", 1, 10]]) {
      const err = validateNumeric(value, label, min, maxValue); if (err) return fail([`traceroute: ${err}`]);
    }
    if (options["-w"] !== undefined) { const err = validateNumeric(options["-w"], "-w", 0.1, 60, true); if (err) return fail([`traceroute: ${err}`]); }
    if (options["-z"] !== undefined) { const err = validateNumeric(options["-z"], "-z", 0, 60, true); if (err) return fail([`traceroute: ${err}`]); }
    if (options["-p"] !== undefined) { const err = validateNumeric(options["-p"], "-p", 1, 65535); if (err) return fail([`traceroute: ${err}`]); }
    if (first > max) return fail(["traceroute: -f 첫 홉은 -m 최대 홉보다 클 수 없습니다."]);
    const mode = flags.has("-I") ? "ICMP" : flags.has("-T") ? "TCP" : flags.has("-U") ? "UDP" : "UDP (default)";
    const available = TRACE_HOPS.slice(first - 1, max);
    const lines = [`traceroute to ${targetInfo.target} (${flags.has("-6") ? "2001:db8::10" : LAB_IP}), ${max} hops max, ${probes} probes per hop · ${mode} · SIMULATION`];
    for (let index = 0; index < available.length; index++) {
      const hop = available[index];
      const hopIp = flags.has("-6") ? ["2001:db8::1", "2001:db8:1::1", "2001:db8:2::10", "2001:db8:3::5", "2001:db8::10"][first + index - 1] || "2001:db8::10" : hop.ip;
      const address = flags.has("-n") ? hopIp : `${hop.name} (${hopIp})`;
      const times = Array.from({ length: probes }, (_, i) => `${hop.time[i % hop.time.length].toFixed(2)} ms`);
      lines.push(`${String(first + index).padStart(2)}  ${address}  ${times.join("  ")}`);
    }
    if (available.length < max - first + 1) lines.push(`Only ${available.length} hop(s) exist in the fixed fixture; later hops are not invented.`);
    if (options["-w"] !== undefined) lines.push(`Probe wait: ${options["-w"]} second(s) (display only).`);
    if (options["-p"] !== undefined) lines.push(`Initial destination port: ${options["-p"]} (TCP/UDP mode metadata only).`);
    if (options["-z"] !== undefined) lines.push(`Inter-probe pause: ${options["-z"]} second(s) (display only).`);
    lines.push("[SIMULATION] No route probes or network packets were sent.");
    return ok(lines);
  }

  const DNS_RECORDS = {
    A: [LAB_IP], AAAA: ["2001:db8::10"], MX: ["10 mail.training-target.local."],
    NS: ["ns1.training-target.local.", "ns2.training-target.local."],
    TXT: ['"v=spf1 include:training-target.local ~all"'],
    CNAME: ["app.training-target.local."]
  };
  function reverseIpv6(address) {
    const input = String(address).toLowerCase();
    if (!input.includes(":")) return null;
    const halves = input.split("::");
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
    const fill = 8 - left.length - right.length;
    if (fill < 0 || (halves.length === 1 && fill !== 0)) return null;
    const groups = [...left, ...Array(fill).fill("0"), ...right];
    if (groups.length !== 8 || groups.some(group => !/^[0-9a-f]{1,4}$/.test(group))) return null;
    const full = groups.map(group => group.padStart(4, "0")).join("");
    return `${full.split("").reverse().join(".")}.ip6.arpa`;
  }
  function runDig(rawArgs) {
    const p = parsedCommand("dig", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help dig"]);
    const { args, flags, options } = p;
    if (flags.has("-4") && flags.has("-6")) return fail(["dig: -4와 -6은 함께 사용할 수 없습니다."]);
    const resolverToken = args.find(item => item.startsWith("@"));
    const resolver = resolverToken ? resolverToken.slice(1) : "192.0.2.53";
    if (!new Set(["192.0.2.53", "dns.training-target.local", "localhost"]).has(resolver)) return fail([`dig: resolver '${resolver}'은 로컬 fixture에 없습니다.`]);
    const positional = args.filter(item => !item.startsWith("@"));
    let name = options["-q"] || positional.find(item => !["A", "AAAA", "MX", "NS", "TXT", "CNAME"].includes(item.toUpperCase()));
    if (!name) return fail(["dig: 조회 이름이 필요합니다. 예: dig @192.0.2.53 training-target.local A"]);
    let type = options["-t"] || positional.find(item => ["A", "AAAA", "MX", "NS", "TXT", "CNAME"].includes(item.toUpperCase())) || "A";
    type = String(type).toUpperCase();
    if (flags.has("-x")) {
      type = "PTR";
      if (name.includes(":")) {
        const reversed = reverseIpv6(name);
        if (!reversed) return fail([`dig: 올바르지 않은 IPv6 주소 '${name}'`]);
        name = reversed;
      } else {
        const parts = name.split(".");
        if (parts.length !== 4 || parts.some(part => !/^\d{1,3}$/.test(part) || Number(part) > 255)) return fail([`dig: -x에는 올바른 IPv4 또는 IPv6 주소가 필요합니다: '${name}'`]);
        name = `${parts.reverse().join(".")}.in-addr.arpa`;
      }
    } else if (!VALID_HOSTS.has(name)) {
      return fail([`dig: '${name}'은 이 로컬 DNS fixture에 등록되어 있지 않습니다.`]);
    }
    if (options["-p"] !== undefined) { const err = validateNumeric(options["-p"], "-p", 1, 65535); if (err) return fail([`dig: ${err}`]); }
    if (!DNS_RECORDS[type] && type !== "PTR") return fail([`dig: 지원하지 않는 record type '${type}'. 지원: A AAAA MX NS TXT CNAME PTR`]);
    const ptrByReverseName = {
      "10.2.0.192.in-addr.arpa": "training-target.local.",
      "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa": "training-target.local."
    };
    const answers = type === "PTR" ? (ptrByReverseName[name] ? [ptrByReverseName[name]] : []) : (DNS_RECORDS[type] || []);
    if (flags.has("+short")) return ok(answers);
    const lines = [];
    if (!flags.has("+noall")) lines.push(`; <<>> DiG HACKHUB LAB <<>> ${name} ${type}`, `;; global options: ${flags.has("+tcp") ? "+tcp" : "+notcp"}`, `;; QUESTION SECTION:`, `;${name}.\tIN\t${type}`);
    if (!flags.has("+noall") || flags.has("+answer")) {
      lines.push(";; ANSWER SECTION:");
      if (answers.length) answers.forEach(answer => lines.push(`${name}.\t300\tIN\t${type}\t${answer}`));
      else lines.push("; no matching answer in fixture");
    }
    if (flags.has("+dnssec")) lines.push(";; DNSSEC: sample DO-bit metadata only; no validation query executed.");
    if (flags.has("+trace")) lines.push(";; Trace mode: synthetic root → training TLD → authoritative sample. No DNS queries sent.");
    if (!flags.has("+noall")) lines.push(`;; SERVER: ${resolver}#${options["-p"] || 53} (local fixture)`);
    if (options["-p"] && !flags.has("+noall")) lines.push(`;; Port override: ${options["-p"]} (fixture metadata only).`);
    if (flags.has("-4")) lines.push(";; Address family: IPv4 transport preference (fixture only).");
    if (flags.has("-6")) lines.push(";; Address family: IPv6 transport preference (fixture only).");
    lines.push("[SIMULATION] Local DNS fixture only; no resolver was contacted.");
    return ok(lines);
  }

  function runHostOrNslookup(command, rawArgs) {
    const p = parsedCommand(command, rawArgs);
    if (p.error) return fail([...p.error, `도움말: help ${command}`]);
    const { args, flags, options } = p;
    if (flags.has("-4") && flags.has("-6")) return fail([`${command}: -4와 -6은 동시에 사용할 수 없습니다.`]);
    if (command === "nslookup" && flags.has("-recurse") && flags.has("-norecurse")) return fail(["nslookup: -recurse와 -norecurse는 함께 사용할 수 없습니다."]);
    const recordTypes = ["A", "AAAA", "MX", "NS", "TXT"];
    const positional = args.filter(item => !recordTypes.includes(item.toUpperCase()));
    const name = positional[0];
    const resolver = positional[1] || "192.0.2.53";
    if (!name) return fail([`${command}: 조회할 호스트명이 필요합니다.`]);
    if (!VALID_HOSTS.has(name)) return fail([`${command}: 이 브라우저 fixture에서 지원하지 않는 이름 '${name}'`]);
    if (!new Set(["192.0.2.53", "dns.training-target.local", "localhost"]).has(resolver)) return fail([`${command}: resolver '${resolver}'은 로컬 fixture에 없습니다.`]);
    const type = String(options["-t"] || options["-type"] || args.find(item => recordTypes.includes(item.toUpperCase())) || "A").toUpperCase();
    if (command === "host") {
      for (const [key, min, max] of [["-W", 1, 60], ["-R", 1, 10]]) if (options[key] !== undefined) { const err = validateNumeric(options[key], key, min, max); if (err) return fail([`host: ${err}`]); }
    }
    if (!DNS_RECORDS[type]) return fail([`${command}: 지원하지 않는 조회 유형 '${type}'`]);
    const value = DNS_RECORDS[type];
    if (command === "nslookup") {
      const port = Number(options["-port"] || 53), timeout = Number(options["-timeout"] || 2), retries = Number(options["-retry"] || 1);
      for (const [n, label, min, max] of [[port, "-port", 1, 65535], [timeout, "-timeout", 1, 60], [retries, "-retry", 1, 10]]) { const error = validateNumeric(n, label, min, max); if (error) return fail([`nslookup: ${error}`]); }
      const transport = flags.has("-vc") ? "TCP" : "UDP";
      const recursion = flags.has("-norecurse") ? "disabled" : "enabled (default)";
      const rows = [`Server: ${resolver}`, `Address: ${resolver}#${port}`, "", `Non-authoritative answer:`, `Name: ${name}`, `Type: ${type}`, ...value.map(item => `Address/Record: ${item}`), `Transport: ${transport} · DNS query family: ${flags.has("-6") ? "IPv6" : flags.has("-4") ? "IPv4" : "default"} · timeout ${timeout}s · retries ${retries} · recursion ${recursion}`];
      if (flags.has("-debug") || flags.has("-d")) rows.push("Debug: static resolver fixture selected; no network request sent.");
      return ok(rows.concat("[SIMULATION] No DNS server was contacted."));
    }
    const rows = [`${name} has ${type} record ${value.join(", ")}`, `DNS query family: ${flags.has("-6") ? "IPv6 transport" : flags.has("-4") ? "IPv4 transport" : "default transport"} (record type remains ${type})`];
    if (flags.has("-a")) rows.push("-a: all available fixture record types", ...Object.entries(DNS_RECORDS).map(([key, recs]) => `${name} ${key}: ${recs.join(", ")}`));
    if (flags.has("-v")) rows.push(`Verbose sample: timeout=${options["-W"] || 5}s, retries=${options["-R"] || 1}, recursion=${flags.has("-r") ? "disabled" : "default"}`);
    rows.push("[SIMULATION] Local DNS fixture; no query was sent.");
    return ok(rows);
  }

  function runWhois(rawArgs) {
    const p = parsedCommand("whois", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help whois"]);
    const { args, flags, options } = p;
    const object = args.find(item => !item.startsWith("-"));
    if (!object) return fail(["whois: 조회 객체가 필요합니다. 예: whois training-target.local"]);
    if (!VALID_HOSTS.has(object) && !object.endsWith(".training-target.local")) return fail([`whois: '${object}'은 이 시뮬레이터의 WHOIS fixture에 등록되어 있지 않습니다. 외부 등록정보를 만들어내지 않습니다.`]);
    if (options["-p"] !== undefined) { const err = validateNumeric(options["-p"], "-p", 1, 65535); if (err) return fail([`whois: ${err}`]); }
    if (options["-h"] && !new Set(["whois.iana.org", "whois.verisign-grs.com"]).has(options["-h"])) return fail([`whois: server '${options["-h"]}'은 도움말에 등록된 fixture 서버가 아닙니다.`]);
    const rows = [
      `Domain Name: ${object}`,
      "Registry Domain ID: TRAINING-0001 (sample)",
      "Registrar: TRAINING REGISTRY (SAMPLE)",
      "Creation Date: 2024-01-01 (sample)",
      "Updated Date: 2026-01-01 (sample)",
      "Status: reserved training record",
      "Name Server: ns1.training-target.local"
    ];
    if (flags.has("-I")) rows.unshift("IANA referral flow: query IANA first → receive authoritative WHOIS server referral → query referred registry (synthetic; no server contacted).", "IANA response: refer=whois.training-registry.local (sample)", "Referral response: training registry record loaded from local fixture.");
    if (options["-h"]) rows.push(`Server override: ${options["-h"]} (not contacted)`);
    if (options["-p"]) rows.push(`Port override: ${options["-p"]} (not contacted)`);
    if (flags.has("-H")) rows.push("Registry legal disclaimer: omitted by -H (no registry response is available in this fixture).");
    else rows.push("Registry legal disclaimer: placeholder notice would be displayed in an actual registry response.");
    if (flags.has("--verbose") || flags.has("-v")) rows.push("Verbose: parser recognized the selected flags and synthetic referral path.");
    if (flags.has("--no-recursion")) rows.push("Referral recursion: disabled (display metadata only).");
    return ok(rows.concat("[SIMULATION] No WHOIS request was sent.") );
  }

  const CURL_HEADERS = [
    "HTTP/1.1 200 OK", "Date: Mon, 30 Nov 2026 00:30:00 GMT", "Server: nginx (sample)",
    "Content-Type: text/html; charset=utf-8", "X-Content-Type-Options: nosniff", "Cache-Control: no-store"
  ];
  function runCurl(rawArgs) {
    const p = parsedCommand("curl", rawArgs);
    if (p.error) return fail([...p.error, "사용법: curl [OPTIONS] URL"]);
    const { args, flags, options } = p;
    const urls = args.filter(item => item.startsWith("http://") || item.startsWith("https://"));
    if (!urls.length) return fail(["curl: URL이 필요합니다."]);
    if (urls.length > 1) return fail(["curl: 이 학습 fixture는 한 번에 URL 하나만 지원합니다."]);
    const url = urls[0];
    if (!url) return fail(["curl: URL이 필요합니다. 예: curl -I https://training-target.local"]);
    let parsedUrl;
    try { parsedUrl = new URL(url); } catch { return fail([`curl: 잘못된 URL '${url}'`]); }
    if (!VALID_HOSTS.has(parsedUrl.hostname)) return fail([`curl: 허용되지 않은 호스트 '${parsedUrl.hostname}'. training-target.local fixture만 지원합니다.`]);
    const customMethod = options["-X"] === undefined ? null : String(options["-X"]).toUpperCase();
    if (customMethod && !["GET", "HEAD"].includes(customMethod)) return fail([`curl: 이 시뮬레이터는 -X ${customMethod} 메서드 fixture를 지원하지 않습니다. 지원: GET, HEAD`]);
    // -X changes the method token; -I independently selects header-only transfer output.
    const dataValues = options["-d"] === undefined ? [] : (Array.isArray(options["-d"]) ? options["-d"] : [options["-d"]]);
    const headerValues = options["-H"] === undefined ? [] : (Array.isArray(options["-H"]) ? options["-H"] : [options["-H"]]);
    const data = dataValues.join("&");
    const method = customMethod || (flags.has("-I") ? "HEAD" : (dataValues.length && !flags.has("-G") ? "POST" : "GET"));
    const headTransfer = flags.has("-I");
    const statusUnavailable = parsedUrl.pathname === "/unavailable";
    const redirect = parsedUrl.pathname === "/redirect";
    const maxTime = Number(options["--max-time"] || 0), connectTime = Number(options["--connect-timeout"] || 0), maxRedirs = Number(options["--max-redirs"] || 50);
    if (options["--max-time"] && (!Number.isFinite(maxTime) || maxTime <= 0)) return fail(["curl: --max-time은 양수여야 합니다."]);
    if (options["--connect-timeout"] && (!Number.isFinite(connectTime) || connectTime <= 0)) return fail(["curl: --connect-timeout은 양수여야 합니다."]);
    if (options["--max-redirs"] && (!Number.isInteger(maxRedirs) || maxRedirs < 0)) return fail(["curl: --max-redirs는 0 이상의 정수여야 합니다."]);
    if (flags.has("-s") && !flags.has("-S") && statusUnavailable) return fail([]);
    if (statusUnavailable) return fail([...(flags.has("-v") ? ["* SIMULATION: synthetic transfer failure for /unavailable"] : []), "curl: (7) Failed to connect to training-target.local (synthetic fixture error)", "[SIMULATION] No connection was opened."]);
    const responseHeaders = [...CURL_HEADERS];
    const requestMetadata = [];
    headerValues.forEach(header => requestMetadata.push(`Request header configured: ${header} (outgoing request metadata; not a response header)`));
    if (options["-A"]) requestMetadata.push(`User-Agent configured: ${options["-A"]} (outgoing request metadata; not a response header)`);
    let status = redirect ? "HTTP/1.1 302 Found" : "HTTP/1.1 200 OK";
    let finalStatus = status;
    const rows = [];
    if (flags.has("-v")) rows.push(`* SIMULATION: ${method} ${parsedUrl.pathname}`, `> ${method} ${parsedUrl.pathname} HTTP/1.1`, `> Host: ${parsedUrl.hostname}`, `> User-Agent: ${options["-A"] || "curl/HACKHUB-v11"}`, ...headerValues.map(header => `> ${header}`));
    if (redirect) {
      rows.push(status, "Location: / (synthetic redirect fixture)");
      if (flags.has("-L") && maxRedirs < 1) return fail(["curl: maximum redirects followed (0); use --max-redirs 1 or greater.", "[SIMULATION] No request or redirect was sent."]);
      if (flags.has("-L")) { finalStatus = "HTTP/1.1 200 OK"; rows.push("* Following one synthetic redirect (no request sent).", finalStatus); }
    } else if (flags.has("-L")) rows.push("Redirect handling: no redirect present in this fixture.");
    if (!redirect || flags.has("-L")) {
      const statusLine = finalStatus;
      const shownResponseHeaders = [...responseHeaders]; shownResponseHeaders[0] = statusLine;
      if (headTransfer || flags.has("-i") || flags.has("-v")) rows.push(...shownResponseHeaders.map(header => flags.has("-v") ? `< ${header}` : header));
      if (!headTransfer) {
        rows.push("", "<html><body>HACKHUB training fixture</body></html>");
      }
    }
    if (method === "HEAD" && !headTransfer) rows.push("Note: -X HEAD changes the method token only. curl transfer behavior is unchanged; use -I/--head for a proper HEAD transfer.");
    if (requestMetadata.length && !flags.has("-v")) rows.push(...requestMetadata);
    if (dataValues.length && flags.has("-G")) rows.push(`GET query mode: data would be appended to the query string (${data}); no request sent.`);
    else if (dataValues.length) rows.push(`Request body configured for ${method}: ${data} (not transmitted in this simulator).`);
    else if (flags.has("-G")) rows.push("-G selected but no -d data was provided; query string is unchanged.");
    if (options["--connect-timeout"] || options["--max-time"] || options["--max-redirs"]) rows.push(`Limits: connect=${options["--connect-timeout"] || "default"}s · total=${options["--max-time"] || "default"}s · max redirects=${maxRedirs}`);
    if (!flags.has("-s")) rows.push(`Transfer summary: method=${method} · response=${redirect && !flags.has("-L") ? 302 : 200} · body=${headTransfer ? "not requested" : "fixture body shown"}`);
    rows.push("[SIMULATION] This output is static. No HTTP request was sent; no header is auto-labelled MISSING by curl.");
    return ok(rows);
  }

  const JOURNAL_ROWS = [
    { time: "Nov 30 09:12:10", text: "sshd[412]: authentication failure", priority: 4, unit: "sshd.service", kernel: false, boot: 0 },
    { time: "Nov 30 09:12:14", text: "nginx[522]: upstream timeout", priority: 3, unit: "nginx.service", kernel: false, boot: 0 },
    { time: "Nov 30 09:13:02", text: "kernel: service warning", priority: 4, unit: "kernel", kernel: true, boot: 0 },
    { time: "Nov 30 09:15:21", text: "systemd[1]: legacy-sync.service state changed", priority: 5, unit: "systemd.service", kernel: false, boot: 0 },
    { time: "Nov 30 09:18:10", text: "sshd[412]: Accepted publickey for analyst", priority: 6, unit: "sshd.service", kernel: false, boot: 0 },
    { time: "Nov 30 09:19:01", text: "network-monitor: periodic outbound indicator recorded", priority: 5, unit: "network-monitor.service", kernel: false, boot: 0 }
  ];
  function priorityNum(value) {
    const map = { emerg: 0, alert: 1, crit: 2, err: 3, error: 3, warning: 4, warn: 4, notice: 5, info: 6, debug: 7 };
    return /^\d$/.test(String(value)) ? Number(value) : map[String(value).toLowerCase()];
  }
  function parseFixtureTime(value) {
    const text = String(value).toLowerCase();
    if (text.includes("yesterday")) return "yesterday";
    if (text.includes("today")) return "today";
    if (text === "now") return "now";
    if (text.includes("1 hour") || text === "1h") return "1h";
    if (text.includes("24 hour") || text === "24h") return "24h";
    if (text.includes("7 day") || text === "7d") return "7d";
    const hm = /(\d{2}:\d{2})/.exec(text); return hm ? hm[1] : null;
  }
  function runJournalctl(rawArgs) {
    const p = parsedCommand("journalctl", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help journalctl"]);
    const { flags, options } = p;
    if (flags.has("--list-boots")) return ok(["IDX BOOT ID                          FIRST ENTRY                  LAST ENTRY", " 0  TRAINING-BOOT-001                Nov 30 08:00                  Nov 30 09:30", "[SIMULATION] One synthetic boot record."]);
    let rows = [...JOURNAL_ROWS];
    if (options["-u"]) rows = rows.filter(row => row.unit === options["-u"] || row.unit.replace(/\.service$/, "") === options["-u"].replace(/\.service$/, ""));
    if (flags.has("-k")) rows = rows.filter(row => row.kernel);
    else if (flags.has("-b")) rows = rows.filter(row => row.boot === 0);
    if (options["-p"]) {
      const range = String(options["-p"]).split("..");
      const low = priorityNum(range[0]), high = range.length > 1 ? priorityNum(range[1]) : low;
      if (low === undefined || high === undefined || low < 0 || high > 7 || low > high) return fail([`journalctl: 잘못된 priority '${options["-p"]}'. 예: warning 또는 err..notice`]);
      rows = range.length === 1
        ? rows.filter(row => row.priority <= low) // one priority includes that level and all more-important levels
        : rows.filter(row => row.priority >= Math.min(low, high) && row.priority <= Math.max(low, high));
    }
    if (options["--since"]) {
      const since = parseFixtureTime(options["--since"]);
      if (since === "yesterday") rows = [...rows];
      else if (since === "today") rows = [...rows];
      else if (since === "now") rows = rows.filter(row => row.time >= "Nov 30 09:30");
      else if (since === "1h") rows = rows.filter(row => row.time >= "Nov 30 08:30");
      else if (since === "24h" || since === "7d") rows = [...rows];
      else if (since && /^\d\d:\d\d$/.test(since)) rows = rows.filter(row => row.time.slice(-5) >= since);
      else return fail([`journalctl: 이 가상 시간 형식은 지원하지 않습니다: ${options["--since"]}`]);
    }
    if (options["--until"]) {
      const until = parseFixtureTime(options["--until"]);
      if (until === "yesterday") rows = [];
      else if (until === "today" || until === "now") rows = [...rows];
      else if (until && /^\d\d:\d\d$/.test(until)) rows = rows.filter(row => row.time.slice(-5) <= until);
      else if (!until || until === "1h" || until === "24h" || until === "7d") return fail([`journalctl: 지원하지 않는 --until 값: ${options["--until"]}`]);
    }
    if (flags.has("-r")) rows.reverse();
    const limit = Number(options["-n"] === undefined ? 10 : options["-n"]);
    if (!Number.isInteger(limit) || limit < 0 || limit > 100) return fail(["journalctl: -n/--lines는 0~100 정수여야 합니다."]);
    rows = rows.slice(0, limit);
    const format = String(options["-o"] || "short");
    if (!["short", "json", "cat", "verbose"].includes(format)) return fail([`journalctl: 지원하지 않는 출력 형식 '${format}'`]);
    if (format === "json") return ok(rows.map(row => JSON.stringify({ MESSAGE: row.text, PRIORITY: row.priority, UNIT: row.unit, _BOOT_ID: "TRAINING-BOOT-001" })));
    if (format === "cat") return ok(rows.map(row => row.text));
    const header = `-- Logs: unit=${options["-u"] || "all"} · priority=${options["-p"] || "all"} · since=${options["--since"] || "all"} · until=${options["--until"] || "now"} --`;
    const formatted = rows.map(row => format === "verbose" ? `${row.time} training ${row.text}\n    PRIORITY=${row.priority} UNIT=${row.unit}` : `${row.time} training ${row.text}`);
    return ok([header, ...formatted, ...(flags.has("--no-pager") ? ["Pager: disabled (--no-pager)."] : ["Pager: terminal pager would be used in a real interactive terminal."]), "[SIMULATION] Static journal fixture; no system journal was queried."]);
  }

  function breToJs(pattern) {
    // A small, documented BRE compatibility layer for the patterns used in this lab.
    return String(pattern)
      .replace(/\\([+?{}|()])/g, "$1")
      .replace(/(^|[^\\])[+?{}|()]/g, match => match.replace(/[+?{}|()]/g, "\\$&"));
  }
  function runGrep(rawArgs) {
    const p = parsedCommand("grep", rawArgs);
    if (p.error) return fail([...p.error, "사용법: grep [OPTIONS] PATTERN FILE"]);
    const { args, flags, options } = p;
    const patterns = [];
    const expressionOptions = options["-e"] === undefined ? [] : (Array.isArray(options["-e"]) ? options["-e"] : [options["-e"]]);
    expressionOptions.forEach(value => patterns.push(String(value)));
    const patternFiles = options["-f"] === undefined ? [] : (Array.isArray(options["-f"]) ? options["-f"] : [options["-f"]]);
    const hasExplicitPattern = expressionOptions.length > 0 || patternFiles.length > 0;
    const positionalPattern = hasExplicitPattern ? null : args[0];
    if (positionalPattern !== null && positionalPattern !== undefined) patterns.push(String(positionalPattern));
    for (const rawPatternFile of patternFiles) {
      const patternFile = normalizeVirtualPath(rawPatternFile);
      const fileContents = virtualFileContents(patternFile);
      if (fileContents === null) return fail(flags.has("-s") ? [] : [`grep: ${rawPatternFile}: pattern file not found`]);
      patterns.push(...fileContents.replace(/\r?\n$/, "").split(/\r?\n/).filter(line => line.length > 0));
    }
    if (flags.has("-E") && flags.has("-F")) return fail(["grep: -E(확장 정규식)와 -F(고정 문자열)는 함께 사용할 수 없습니다."]);
    const paths = hasExplicitPattern ? args : args.slice(1);
    if (!patterns.length) return fail(["grep: 검색 패턴이 필요합니다. -e PATTERN, -f FILE 또는 PATTERN 형식을 사용하세요."]);
    if (!paths.length) return fail(["grep: 검색할 파일 또는 디렉터리 경로가 필요합니다.", "예: grep -n 'Failed password' /var/log/auth.log"]);
    const maxMatches = options["-m"] === undefined ? Infinity : Number(options["-m"]);
    if (options["-m"] !== undefined && (!Number.isInteger(maxMatches) || maxMatches < 0 || maxMatches > 10000)) return fail(["grep: -m은 0~10000 정수여야 합니다."]);
    const before = Number(options["-B"] !== undefined ? options["-B"] : (options["-C"] !== undefined ? options["-C"] : 0));
    const after = Number(options["-A"] !== undefined ? options["-A"] : (options["-C"] !== undefined ? options["-C"] : 0));
    if (![before, after].every(n => Number.isInteger(n) && n >= 0 && n <= 20)) return fail(["grep: -A/-B/-C 값은 0~20 정수여야 합니다."]);

    const files = [];
    let fileErrors = false;
    for (const rawPath of paths) {
      const normalized = normalizeVirtualPath(rawPath, state.cwd);
      const content = virtualFileContents(normalized);
      if (content !== null) { files.push({ path: normalized, content }); continue; }
      if (VIRTUAL_DIRS[normalized]) {
        if (!flags.has("-r") && !flags.has("-R")) return fail([`grep: ${rawPath}: Is a directory`, "디렉터리를 검색하려면 -r을 사용하세요."]);
        const childFiles = Object.keys(VIRTUAL_FILES).filter(file => file.startsWith(normalized.replace(/\/$/, "") + "/"));
        childFiles.forEach(path => files.push({ path, content: virtualFileContents(path) }));
        continue;
      }
      if (!flags.has("-s")) return fail([`grep: ${rawPath}: 가상 파일 또는 디렉터리를 찾을 수 없습니다.`]);
      fileErrors = true;
    }
    if (!files.length) return flags.has("-s") ? fail([]) : ok([]);

    const compilePattern = source => {
      const regexText = flags.has("-F") ? escapeRegExp(source) : flags.has("-E") ? source : breToJs(source);
      try { return new RegExp(regexText, flags.has("-i") ? "i" : ""); }
      catch (error) { throw new Error(`잘못된 정규식 '${source}': ${error.message}`); }
    };
    let regexes;
    try { regexes = patterns.map(compilePattern); }
    catch (error) { return fail([`grep: ${error.message}`]); }
    const multipleFiles = files.length > 1;
    const rendered = [];
    let totalMatches = 0;
    for (const file of files) {
      const sourceRows = file.content.replace(/\n$/, "").split("\n");
      const matchedIndexes = [];
      if (maxMatches > 0) {
        for (let i = 0; i < sourceRows.length; i++) {
          const line = sourceRows[i];
          let match = regexes.some(regex => {
            regex.lastIndex = 0;
            if (flags.has("-x")) return new RegExp(`^(?:${regex.source})$`, flags.has("-i") ? "i" : "").test(line);
            if (flags.has("-w")) return new RegExp(`\\b(?:${regex.source})\\b`, flags.has("-i") ? "i" : "").test(line);
            return regex.test(line);
          });
          if (flags.has("-v")) match = !match;
          if (match) matchedIndexes.push(i);
          if (matchedIndexes.length >= maxMatches) break;
        }
      }
      totalMatches += matchedIndexes.length;
      if (flags.has("-q")) continue;
      const filePrefix = multipleFiles ? `${file.path}:` : "";
      if (flags.has("-c")) { rendered.push(`${filePrefix}${matchedIndexes.length}`); continue; }
      if (flags.has("-l")) { if (matchedIndexes.length) rendered.push(file.path); continue; }
      const included = new Set();
      matchedIndexes.forEach(index => {
        for (let j = Math.max(0, index - before); j <= Math.min(sourceRows.length - 1, index + after); j++) included.add(j);
      });
      const fileRows = [];
      let previousIncluded = -2;
      [...included].sort((a,b) => a-b).forEach(index => {
        if ((flags.has("-A") || flags.has("-B") || flags.has("-C")) && index > previousIncluded + 1) fileRows.push("--");
        previousIncluded = index;
        const isMatch = matchedIndexes.includes(index);
        const prefix = `${filePrefix}${flags.has("-n") ? `${index + 1}${isMatch ? ":" : "-"}` : ""}`;
        const colorMode = options["--color"] || (flags.has("--color") ? "auto" : "never");
        // The simulated terminal is color-capable, so grep --color=auto renders SGR highlights here.
        const colorEnabled = flags.has("--color") && (colorMode === "always" || colorMode === "auto") && isMatch && !flags.has("-v");
        const paint = value => {
          if (!colorEnabled) return value;
          let colored = value;
          regexes.forEach(regex => {
            const matcher = new RegExp(regex.source, `${flags.has("-i") ? "i" : ""}g`);
            colored = colored.replace(matcher, hit => `\u001b[01;31m${hit}\u001b[0m`);
          });
          return colored;
        };
        if (flags.has("-o") && isMatch && !flags.has("-v")) {
          regexes.forEach(regex => {
            const globalRegex = new RegExp(regex.source, `${flags.has("-i") ? "i" : ""}g`);
            for (const hit of sourceRows[index].matchAll(globalRegex)) fileRows.push(`${prefix}${paint(hit[0])}`);
          });
        } else fileRows.push(`${prefix}${paint(sourceRows[index])}`);
      });
      rendered.push(...fileRows);
    }
    if (flags.has("-q")) return totalMatches && !fileErrors ? ok([]) : fail([]);
    if (!rendered.length) rendered.push("(no matching lines)");
    if (flags.has("--color")) {
      const when = options["--color"] || "auto";
      if (!["always", "never", "auto"].includes(when)) return fail([`grep: --color=${when} 값은 always, never, auto 중 하나여야 합니다.`]);
    }
    rendered.push(`# grep: ${totalMatches} matching line(s) across ${files.length} file(s); patterns=${patterns.length}; -m=${options["-m"] === undefined ? "unlimited" : maxMatches}; flags=${getOptionSummary(p.parsed)}`);
    return fileErrors ? fail(rendered) : ok(rendered);
  }

  function runUfw(rawArgs) {
    const p = parsedCommand("ufw", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help ufw"]);
    const { args, flags } = p;
    const action = String(args[0] || "status").toLowerCase();
    const sub = String(args[1] || "").toLowerCase();
    const forbidden = new Set(["enable", "disable", "reset", "allow", "deny", "reject", "limit", "delete", "insert", "route"]);
    if (forbidden.has(action)) return fail([`ufw ${action}: 이 프로젝트는 읽기 전용으로 방화벽 정책 변경을 지원하지 않습니다.`, "지원 조회: ufw status [verbose|numbered] · ufw show added · ufw version"]);
    if (action === "version") return ok(["ufw 0.36 (synthetic compatibility label)"]);
    if (action === "show" && sub === "added") return ok(["Added user rules (SAMPLE)", "ufw allow 80/tcp", "ufw allow 443/tcp", "[SIMULATION] Rules are documentation samples only."]);
    if (action !== "status") return fail(["ufw: 이 학습 프로필은 status, show added, version만 지원합니다."]);
    if (!["", "verbose", "numbered"].includes(sub)) return fail([`ufw status: 알 수 없는 인수 '${sub}'`]);
    const rules = ["22/tcp ALLOW IN 192.0.2.0/24", "80/tcp ALLOW IN Anywhere", "443/tcp ALLOW IN Anywhere"];
    const lines = ["Status: active (SAMPLE)"];
    if (sub === "verbose") lines.push("Logging: on (low)", "Default: deny (incoming), allow (outgoing), disabled (routed)", "New profiles: skip");
    if (sub === "numbered") rules.forEach((rule, i) => lines.push(`[ ${i + 1}] ${rule}`));
    else lines.push(...rules);
    if (flags.has("--dry-run")) lines.unshift("[DRY RUN] No change operation is available; showing the read-only fixture.");
    return ok(lines.concat("[SIMULATION] No firewall rule was read from or written to the host."));
  }

  function runIptables(rawArgs) {
    const p = parsedCommand("iptables", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help iptables"]);
    const { args, flags, options } = p;
    const table = String(options["-t"] || "filter");
    const tableChains = {
      filter: ["INPUT", "FORWARD", "OUTPUT"],
      nat: ["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"],
      mangle: ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
      raw: ["PREROUTING", "OUTPUT"]
    };
    if (!tableChains[table]) return fail([`iptables: 지원하지 않는 table '${table}'`]);
    if (flags.has("-L") && flags.has("-S")) return fail(["iptables: -L(표 형식)과 -S(명령 형식)는 한 번에 하나만 사용하세요."]);
    const actionArgs = args.filter(item => item !== "-L" && item !== "-S");
    if (actionArgs.length > 1) return fail(["iptables: 체인 이름은 하나만 지정할 수 있습니다."]);
    const chain = actionArgs[0] || null;
    if (chain && !tableChains[table].includes(chain)) return fail([`iptables: ${table} 테이블에 '${chain}' 체인이 없습니다.`, `사용 가능: ${tableChains[table].join(", ")}`]);
    const data = {
      filter: [
        { chain: "INPUT", target: "ACCEPT", proto: "tcp", source: "0.0.0.0/0", destination: "0.0.0.0/0", extra: "tcp dpt:443", packets: 1820, bytes: 221000 },
        { chain: "INPUT", target: "ACCEPT", proto: "tcp", source: "0.0.0.0/0", destination: "0.0.0.0/0", extra: "tcp dpt:80", packets: 940, bytes: 107000 },
        { chain: "OUTPUT", target: "ACCEPT", proto: "all", source: "0.0.0.0/0", destination: "0.0.0.0/0", extra: "", packets: 1220, bytes: 88000 },
        { chain: "FORWARD", target: "DROP", proto: "all", source: "0.0.0.0/0", destination: "0.0.0.0/0", extra: "", packets: 0, bytes: 0 }
      ],
      nat: [
        { chain: "POSTROUTING", target: "MASQUERADE", proto: "all", source: "192.0.2.0/24", destination: "0.0.0.0/0", extra: "", packets: 18, bytes: 2048 },
        { chain: "PREROUTING", target: "DNAT", proto: "tcp", source: "0.0.0.0/0", destination: "198.51.100.10", extra: "tcp dpt:443 to:192.0.2.10:443", packets: 12, bytes: 960 }
      ],
      mangle: [],
      raw: []
    }[table];
    const policies = Object.fromEntries(tableChains[table].map(name => [name, table === "filter" && ["INPUT", "FORWARD"].includes(name) ? "DROP" : "ACCEPT"]));
    const selectedChains = chain ? [chain] : tableChains[table];
    if (flags.has("-S")) {
      const lines = [`# table ${table}`];
      selectedChains.forEach(name => lines.push(`-P ${name} ${policies[name]}`));
      data.filter(row => selectedChains.includes(row.chain)).forEach(row => {
        lines.push(`-A ${row.chain} ${row.target} ${row.proto} -- ${row.source} ${row.destination}${row.extra ? ` ${row.extra}` : ""}`);
      });
      return ok(lines.concat("[SIMULATION] Read-only rule fixture; no firewall configuration was changed."));
    }
    if (!flags.has("-L")) return fail(["iptables: 조회 명령을 지정하세요: -L 또는 -S", "예: iptables -L · iptables -t nat -L POSTROUTING -n -v"]);
    const lines = [];
    selectedChains.forEach((selected, chainIndex) => {
      if (chainIndex) lines.push("");
      lines.push(`Chain ${selected} (policy ${policies[selected]})`);
      lines.push(flags.has("-v")
        ? " pkts bytes target     prot opt in     out     source               destination"
        : "target     prot opt source               destination");
      const rules = data.filter(row => row.chain === selected);
      rules.forEach((row, index) => {
        const prefix = flags.has("--line-numbers") ? `${index + 1} ` : "";
        const target = row.target.padEnd(10);
        const source = flags.has("-n") ? row.source : row.source.replace("192.0.2.0/24", "training-lan/24");
        const destination = flags.has("-n") ? row.destination : row.destination.replace("198.51.100.10", "edge.training.local");
        if (flags.has("-v")) {
          const packets = flags.has("-x") ? String(row.packets) : row.packets.toLocaleString("en-US");
          const bytes = flags.has("-x") ? String(row.bytes) : row.bytes.toLocaleString("en-US");
          lines.push(`${prefix}${packets.padStart(5)} ${bytes.padStart(7)} ${target} ${row.proto.padEnd(4)} --   *      *       ${source.padEnd(20)} ${destination}${row.extra ? ` ${row.extra}` : ""}`);
        } else {
          lines.push(`${prefix}${target} ${row.proto.padEnd(4)} -- ${source.padEnd(20)} ${destination}${row.extra ? ` ${row.extra}` : ""}`);
        }
      });
      if (!rules.length) lines.push("(no rules in selected fixture chain)");
    });
    if (flags.has("-v")) lines.push(`Counters: ${flags.has("-x") ? "exact" : "formatted"} packet/byte counters shown.`);
    if (flags.has("--line-numbers")) lines.push("Rule numbers are local to each displayed chain.");
    return ok(lines.concat(`[SIMULATION] Read-only ${table} table fixture; no firewall rule was queried from or written to the host.`));
  }

  const PROCESS_ROWS = [
    { user: "root", pid: 1, ppid: 0, cpu: 0.0, mem: 0.4, tty: "?", stat: "Ss", stime: "08:00", time: "00:00:03", command: "systemd", sessionLeader: true },
    { user: "root", pid: 412, ppid: 1, cpu: 0.1, mem: 0.8, tty: "?", stat: "Ss", stime: "08:01", time: "00:00:01", command: "sshd", sessionLeader: true },
    { user: "www-data", pid: 522, ppid: 1, cpu: 0.2, mem: 1.8, tty: "?", stat: "S", stime: "08:02", time: "00:00:10", command: "nginx: worker", sessionLeader: false },
    { user: "app", pid: 610, ppid: 1, cpu: 0.5, mem: 2.1, tty: "?", stat: "S", stime: "08:03", time: "00:00:14", command: "app-server", sessionLeader: false },
    { user: "analyst", pid: 801, ppid: 790, cpu: 0.0, mem: 0.1, tty: "pts/0", stat: "R+", stime: "09:00", time: "00:00:00", command: "bash (virtual)", sessionLeader: false }
  ];
  const PS_FIELDS = new Set(["user", "uid", "pid", "ppid", "c", "pcpu", "%cpu", "pmem", "%mem", "tty", "stat", "stime", "time", "comm", "args", "cmd"]);
  function runPs(rawArgs) {
    const p = parsedCommand("ps", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help ps"]);
    const { flags, options, args } = p;
    const bsd = args.includes("aux") || args.includes("auwx") || args.includes("axu");
    if (args.some(arg => /^[a-z]+$/i.test(arg) && arg !== "aux" && arg !== "auwx" && arg !== "axu")) return fail(["ps: 이 학습 프로필에서 지원하는 BSD 스타일은 aux뿐입니다."]);
    let rows = [...PROCESS_ROWS];
    const all = flags.has("-e") || flags.has("-A") || bsd;
    const explicitSelectors = flags.has("-p") || flags.has("-u");
    if (explicitSelectors) {
      rows = rows.filter(row => (flags.has("-p") && String(row.pid) === String(options["-p"])) || (flags.has("-u") && row.user === options["-u"]));
    }
    if (flags.has("-r")) rows = rows.filter(row => row.stat.includes("R"));
    if (!all && !explicitSelectors && !flags.has("-a") && !flags.has("-x")) rows = rows.filter(row => row.tty === "pts/0");
    if (flags.has("-a") && !flags.has("-x") && !all) rows = rows.filter(row => row.tty !== "?" && !row.sessionLeader);
    if (flags.has("-x") && !flags.has("-a") && !all) rows = rows.filter(row => row.tty === "?" || row.tty === "pts/0");
    if (options["--sort"]) {
      const rawKey = String(options["--sort"]);
      const descending = rawKey.startsWith("-");
      const key = rawKey.replace(/^[+-]/, "");
      if (!["pid", "%cpu", "%mem"].includes(key)) return fail(["ps: unsupported sort key " + rawKey]);
      const field = key === "%cpu" ? "cpu" : key === "%mem" ? "mem" : "pid";
      rows.sort((a,b) => (descending ? -1 : 1) * (a[field] - b[field]));
    }
    const cols = String(options["-o"] || (bsd ? "user,pid,%cpu,%mem,tty,stat,comm" : flags.has("-f") ? "uid,pid,ppid,c,stime,tty,time,cmd" : all ? "pid,tty,stat,time,comm" : "pid,tty,stat,time,comm")).split(",").map(x => x.trim());
    const aliases = { c: "cpu", pcpu: "cpu", "%cpu": "cpu", pmem: "mem", "%mem": "mem", args: "command", cmd: "command", comm: "command", uid: "user" };
    const bad = cols.filter(col => !PS_FIELDS.has(col));
    if (bad.length) return fail([`ps: 알 수 없는 output field: ${bad.join(", ")}`, `지원 fields: ${[...PS_FIELDS].join(", ")}`]);
    const labels = { user:"USER", uid:"UID", pid:"PID", ppid:"PPID", cpu:"%CPU", mem:"%MEM", tty:"TTY", stat:"STAT", stime:"STIME", time:"TIME", command:"COMMAND" };
    const valFor = (row, col) => {
      const key = aliases[col] || col;
      if (key === "user") return col === "uid" ? ({ root: "0", "www-data": "33", app: "1002", analyst: "1001" }[row.user]) : row.user;
      return row[key] ?? "?";
    };
    const lines = [cols.map(col => (col === "c" ? "C" : (labels[aliases[col] || col] || col.toUpperCase())).padEnd(13)).join("")];
    rows.forEach(row => lines.push(cols.map(col => String(valFor(row, col)).padEnd(13)).join("")));
    if (!rows.length) lines.push("(no matching processes)");
    lines.push(`Selection: ${all ? "all fixture processes" : "selected process set"}${bsd ? " · BSD aux personality" : ""}`);
    return ok(lines.concat("[SIMULATION] Synthetic process table; no process was queried."));
  }

  const LSOF_ROWS = [
    { command: "nginx", pid: 522, user: "www-data", type: "IPv4", proto: "TCP", host: "*", port: "443", name: "*:443 (LISTEN)" },
    { command: "nginx", pid: 522, user: "www-data", type: "IPv4", proto: "TCP", host: "*", port: "80", name: "*:80 (LISTEN)" },
    { command: "sshd", pid: 412, user: "root", type: "IPv4", proto: "TCP", host: "*", port: "22", name: "*:22 (LISTEN)" },
    { command: "dns-cache", pid: 205, user: "system", type: "IPv4", proto: "UDP", host: "127.0.0.1", port: "53", name: "127.0.0.1:53" },
    { command: "app-server", pid: 610, user: "app", type: "IPv4", proto: "TCP", host: "192.0.2.10", port: "8443", name: "192.0.2.10:8443 (ESTABLISHED)" }
  ];
  function runLsof(rawArgs) {
    const normalizedArgs = rawArgs.flatMap(token => token.startsWith("-i") && token !== "-i" ? ["-i", token.slice(2)] : [token]);
    const p = parsedCommand("lsof", normalizedArgs);
    if (p.error) return fail([...p.error, "도움말: help lsof"]);
    const { flags, options } = p;
    const groups = [];
    if (flags.has("-i")) {
      const value = String(options["-i"] === true ? "" : options["-i"]);
      groups.push(row => {
        const proto = /TCP|UDP/i.exec(value)?.[0]?.toUpperCase();
        const port = /:(\d+)/.exec(value)?.[1];
        const rawHost = /@([^:]+)/.exec(value)?.[1];
        const host = rawHost === "training-target.local" ? "192.0.2.10" : rawHost;
        return (!proto || row.proto === proto) && (!port || row.port === port) && (!host || row.host === host || row.host === "*");
      });
    }
    if (options["-p"]) groups.push(row => String(row.pid) === String(options["-p"]));
    if (options["-u"]) groups.push(row => row.user === options["-u"]);
    if (options["-c"]) groups.push(row => row.command.startsWith(String(options["-c"])));
    let rows = [...LSOF_ROWS];
    if (groups.length) rows = rows.filter(row => flags.has("-a") ? groups.every(fn => fn(row)) : groups.some(fn => fn(row)));
    if (flags.has("-t")) return ok(rows.map(row => String(row.pid)).filter((item, index, arr) => arr.indexOf(item) === index));
    const numeric = flags.has("-n"), portNumeric = flags.has("-P");
    const lines = ["COMMAND     PID USER       FD   TYPE   DEVICE NAME"];
    rows.forEach(row => {
      const displayName = !portNumeric ? row.name.replace(/:443(?=$|\s)/, ":https").replace(/:80(?=$|\s)/, ":http").replace(/:22(?=$|\s)/, ":ssh").replace(/:53(?=$|\s)/, ":domain") : row.name;
      const host = numeric ? row.host : (row.host === "127.0.0.1" ? "localhost" : row.host);
      lines.push(`${row.command.padEnd(11)} ${String(row.pid).padEnd(3)} ${row.user.padEnd(10)}  5u   ${row.type.padEnd(6)} 0,0 ${displayName.replace(row.host, host)}`);
    });
    if (!rows.length) lines.push("(no matching open files in fixture)");
    if (flags.has("-a")) lines.push("Selection logic: AND across specified selection groups.");
    else if (groups.length > 1) lines.push("Selection logic: OR across specified selection groups (default).");
    lines.push(`Numeric host=${numeric}; numeric port=${portNumeric}; socket selector=${groups.length ? "active" : "none"}.`);
    return ok(lines.concat("[SIMULATION] Read-only fixture; no process or file descriptor was inspected."));
  }

  const SYSTEM_UNITS = [
    { unit: "nginx.service", load: "loaded", active: "active", sub: "running", unitFileState: "enabled", description: "A high performance web server", type: "service" },
    { unit: "sshd.service", load: "loaded", active: "active", sub: "running", unitFileState: "enabled", description: "OpenSSH server daemon", type: "service" },
    { unit: "legacy-sync.service", load: "loaded", active: "failed", sub: "failed", unitFileState: "disabled", description: "Unapproved sample service metadata", type: "service" },
    { unit: "app.socket", load: "loaded", active: "active", sub: "listening", unitFileState: "static", description: "Application socket", type: "socket" },
    { unit: "multi-user.target", load: "loaded", active: "active", sub: "active", unitFileState: "static", description: "Multi-user system", type: "target" },
    { unit: "logrotate.timer", load: "loaded", active: "inactive", sub: "dead", unitFileState: "enabled", description: "Log rotation timer", type: "timer" }
  ];
  function runSystemctl(rawArgs) {
    const p = parsedCommand("systemctl", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help systemctl"]);
    const { args, flags, options } = p;
    const verb = args[0] || "list-units";
    if (["start", "stop", "restart", "enable", "disable", "mask", "unmask", "daemon-reload"].includes(verb)) return fail([`systemctl ${verb}: 서비스 상태 변경은 안전상 비활성화되어 있습니다.`, "조회 전용: systemctl --failed · systemctl status nginx.service"]);
    if (verb === "--failed") return ok(["  UNIT                 LOAD   ACTIVE SUB    DESCRIPTION", ...SYSTEM_UNITS.filter(row => row.active === "failed").map(row => `  ${row.unit.padEnd(20)} ${row.load} ${row.active} ${row.sub} ${row.description}`), "[SIMULATION] One failed-unit fixture."]);
    if (verb === "status" || args[0] === "status") {
      const name = args[1];
      if (!name) return fail(["systemctl status: unit 이름이 필요합니다. 예: systemctl status nginx.service"]);
      const unit = SYSTEM_UNITS.find(row => row.unit === name || row.unit === (name.includes(".") ? name : name + ".service"));
      if (!unit) return fail([`systemctl: ${name}: fixture에 없는 unit입니다.`]);
      const pidByUnit = { "sshd.service": 412, "nginx.service": 522, "app.service": 610, "systemd.service": 1 }; const pid = pidByUnit[unit.unit]; const pidLine = pid && unit.active === "active" ? [`   Main PID: ${pid} (sample)`] : []; return ok([`● ${unit.unit} - ${unit.description}`, `   Loaded: ${unit.load} (/usr/lib/systemd/system/${unit.unit}; static fixture)`, `   Active: ${unit.active} (${unit.sub})`, ...pidLine, "[SIMULATION] Unit status is synthetic; no systemctl process was run."]);
    }
    if (verb === "list-unit-files") return ok(["UNIT FILE                 STATE", ...SYSTEM_UNITS.map(row => `${row.unit.padEnd(25)} ${row.unitFileState}`), "[SIMULATION] Unit-file inventory fixture."]);
    if (verb === "show") {
      const name = args[1];
      const unit = SYSTEM_UNITS.find(row => row.unit === name || row.unit === (name && name.includes(".") ? name : name + ".service"));
      if (!unit) return fail(["systemctl show: 존재하는 fixture unit 이름을 지정하세요."]);
      return ok([`Id=${unit.unit}`, `LoadState=${unit.load}`, `ActiveState=${unit.active}`, `SubState=${unit.sub}`, `Description=${unit.description}`]);
    }
    let rows = [...SYSTEM_UNITS];
    if (flags.has("--failed")) rows = rows.filter(row => row.active === "failed");
    if (!flags.has("--all") && !flags.has("--failed")) rows = rows.filter(row => row.active !== "inactive");
    if (options["--type"]) rows = rows.filter(row => row.type === options["--type"]);
    if (options["--state"]) rows = rows.filter(row => row.active === options["--state"]);
    const lines = ["UNIT                    LOAD   ACTIVE   SUB       DESCRIPTION"];
    rows.forEach(row => lines.push(`${row.unit.padEnd(23)} ${row.load.padEnd(6)} ${row.active.padEnd(8)} ${row.sub.padEnd(9)} ${row.description}`));
    if (!rows.length) lines.push("0 loaded units listed.");
    if (flags.has("--no-pager")) lines.push("Pager: disabled.");
    if (flags.has("--full")) lines.push("Unit description width: untruncated.");
    if (flags.has("--plain")) lines.push("Tree decoration: disabled.");
    return ok(lines.concat("[SIMULATION] Static unit inventory; no service state was changed."));
  }

  const LAST_ROWS = [
    { user: "analyst", tty: "pts/0", host: "192.0.2.25", start: "Mon Nov 30 09:00:12", end: "still logged in", duration: "00:30" },
    { user: "operator", tty: "pts/1", host: "192.0.2.26", start: "Mon Nov 30 08:11:02", end: "Mon Nov 30 08:45:00", duration: "00:33" },
    { user: "reboot", tty: "system boot", host: "6.8.0-hackhub", start: "Wed Nov 18 06:16:00", end: "still running", duration: "12+ days" }
  ];
  function runLast(rawArgs) {
    const p = parsedCommand("last", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help last"]);
    const { flags, options } = p;
    const count = Number(options["-n"] || 10);
    if (!Number.isInteger(count) || count < 0 || count > 100) return fail(["last: -n은 0~100 정수여야 합니다."]);
    let rows = [...LAST_ROWS];
    if (!flags.has("-x")) rows = rows.filter(row => row.user !== "reboot");
    rows = rows.slice(0, count);
    const output = [flags.has("-a") ? "USER     TTY      LOGIN TIME                  STATUS                         HOST" : "USER     TTY      HOST              LOGIN TIME                  STATUS", ...rows.map(row => flags.has("-a")
      ? `${row.user.padEnd(8)} ${row.tty.padEnd(8)} ${flags.has("-F") ? row.start : row.start.replace("Mon Nov 30 ", "") }  ${row.end} (${row.duration})  ${row.host}`
      : `${row.user.padEnd(8)} ${row.tty.padEnd(8)} ${row.host.padEnd(17)} ${flags.has("-F") ? row.start : row.start.replace("Mon Nov 30 ", "") }  ${row.end} (${row.duration})`)];
    if (flags.has("-w")) output.push("-w: full-width user and host fields are retained in this fixture.");
    return ok(output.concat("[SIMULATION] Synthetic login history; no account log was read."));
  }
  function runWho(rawArgs) {
    const p = parsedCommand("who", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help who"]);
    const { flags } = p;
    const sessions = [
      { name: "analyst", line: "pts/0", time: "2026-11-30 09:00", idle: ".", pid: 801, host: "192.0.2.25", state: "+" },
      { name: "operator", line: "pts/1", time: "2026-11-30 08:11", idle: "00:45", pid: 702, host: "192.0.2.26", state: "+" }
    ];
    if (flags.has("-q")) return ok([sessions.map(row => row.name).join(" "), `# users=${sessions.length}`, "[SIMULATION] Session fixture only; no live login database was queried."]);

    const rows = [];
    const eventSelectors = flags.has("-b") || flags.has("-r") || flags.has("-d");
    const sessionSelectors = flags.has("-m") || flags.has("-u") || flags.has("-T");
    const eventOnly = eventSelectors && !sessionSelectors && !flags.has("-a");

    // -b/-r/-d select system events; combining them must not implicitly append active users.
    if (flags.has("-a") || flags.has("-b")) rows.push("system boot  2026-11-18 06:16");
    if (flags.has("-a") || flags.has("-r")) rows.push("run-level 5  2026-11-18 06:16");
    if (flags.has("-a") || flags.has("-d")) rows.push("LOGIN      tty1     2026-11-18 06:16  dead process (sample)");
    if (eventOnly) return ok([...(flags.has("-H") ? ["NAME       LINE         TIME"] : []), ...rows, "[SIMULATION] Session fixture only; no live login database was queried."]);

    let selected = sessions;
    if (flags.has("-m")) selected = sessions.slice(0, 1); // current terminal fixture
    if (flags.has("-H")) rows.unshift("NAME     LINE     TIME                 IDLE  PID  COMMENT");
    selected.forEach(row => {
      const showIdle = flags.has("-u") || flags.has("-a");
      const idle = showIdle ? row.idle.padEnd(5) : "";
      const pid = showIdle ? String(row.pid).padEnd(5) : "";
      const terminalState = flags.has("-T") || flags.has("-a") ? `${row.state} ` : "";
      rows.push(`${terminalState}${row.name.padEnd(8)} ${row.line.padEnd(7)} ${row.time}${showIdle ? ` ${idle} ${pid} (${row.host})` : ` (${row.host})`}`);
    });
    return ok(rows.concat("[SIMULATION] Session fixture only; no live login database was queried."));
  }

  function runDf(rawArgs) {
    const p = parsedCommand("df", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help df"]);
    const { flags, args } = p;
    // GNU df processes scale options in order; the last scale option wins.
    const unitOption = p.parsed.options.filter(item => ["-h", "-H", "-k", "-m"].includes(item.flag)).at(-1)?.flag || "-k";
    const allFs = [{ name: "/dev/vda1", type: "ext4", total: 40 * 1024 ** 3, used: 18 * 1024 ** 3, avail: 20 * 1024 ** 3, mounted: "/", inodeTotal: 262144, inodeUsed: 48210 }, { name: "tmpfs", type: "tmpfs", total: 2 * 1024 ** 3, used: 10 * 1024 ** 2, avail: 2038 * 1024 ** 2, mounted: "/run", inodeTotal: 131072, inodeUsed: 220 }];
    const fs = [];
    if (!args.length) fs.push(...allFs);
    else for (const target of args) {
      const row = ["/", "/home", "/var", "/usr", "/dev/vda1"].includes(target) ? allFs[0] : ["/run", "tmpfs"].includes(target) ? allFs[1] : null;
      if (!row) return fail(["df: " + target + " is not in the training fixture"]);
      if (!fs.includes(row)) fs.push(row);
    }
    if (flags.has("-i")) return ok([flags.has("-T") ? "Filesystem       Type   Inodes  IUsed  IFree IUse% Mounted on" : "Filesystem       Inodes  IUsed  IFree IUse% Mounted on", ...fs.map(row => `${row.name.padEnd(16)} ${flags.has("-T") ? row.type.padEnd(6) + " " : ""}${String(row.inodeTotal).padStart(7)} ${String(row.inodeUsed).padStart(6)} ${String(row.inodeTotal-row.inodeUsed).padStart(6)} ${String(Math.round(row.inodeUsed/row.inodeTotal*100)).padStart(4)}% ${row.mounted}`), "[SIMULATION] Inode usage fixture."]);
    const posixUnit = unitOption === "-h" || unitOption === "-H" ? "Size" : unitOption === "-m" ? "1M-blocks" : "1024-blocks";
    const header = flags.has("-P")
      ? `Filesystem  ${flags.has("-T") ? "Type  " : ""}${posixUnit.padEnd(11)} Used  Available  Capacity  Mounted on`
      : `Filesystem${flags.has("-T") ? "  Type" : ""}  Size  Used  Avail  Use%  Mounted on`;
    const lines = [header];
    for (const row of fs) {
      let total, used, avail;
      if (unitOption === "-h") { total = humanBytes(row.total, 1024); used = humanBytes(row.used, 1024); avail = humanBytes(row.avail, 1024); }
      else if (unitOption === "-H") { total = humanBytes(row.total, 1000); used = humanBytes(row.used, 1000); avail = humanBytes(row.avail, 1000); }
      else {
        const divisor = unitOption === "-m" ? 1024 ** 2 : 1024;
        total = Math.floor(row.total / divisor).toLocaleString("en-US"); used = Math.floor(row.used / divisor).toLocaleString("en-US"); avail = Math.floor(row.avail / divisor).toLocaleString("en-US");
      }
      const percent = `${Math.round(row.used / row.total * 100)}%`;
      lines.push(flags.has("-P")
        ? `${row.name.padEnd(12)} ${flags.has("-T") ? row.type.padEnd(6) + " " : ""}${total.padStart(11)} ${used.padStart(6)} ${avail.padStart(10)} ${percent.padStart(8)} ${row.mounted}`
        : `${row.name.padEnd(12)} ${flags.has("-T") ? row.type.padEnd(6) : ""} ${total.padStart(7)} ${used.padStart(6)} ${avail.padStart(7)} ${percent.padStart(5)} ${row.mounted}`);
    }
    lines.push(`Unit: ${unitOption === "-h" ? "1024-based human-readable" : unitOption === "-H" ? "1000-based SI" : unitOption === "-m" ? "1 MiB blocks" : "1 KiB blocks"} (last scale option wins).`);
    return ok(lines.concat("[SIMULATION] Static filesystem capacity fixture."));
  }

  function runFree(rawArgs) {
    const p = parsedCommand("free", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help free"]);
    const { flags } = p;
    const unitFlags = ["-b", "-k", "-m", "-g", "-h"].filter(flag => flags.has(flag));
    if (unitFlags.length > 1) return fail([`free: 단위 옵션은 하나만 선택하세요: ${unitFlags.join(", ")}`]);
    const total = 8 * 1024 * 1024, used = 3.1 * 1024 * 1024, free = 2.9 * 1024 * 1024;
    const buffers = 0.4 * 1024 * 1024, cache = 1.6 * 1024 * 1024, shared = 0.2 * 1024 * 1024, available = 4.2 * 1024 * 1024;
    const unit = flags.has("-b") ? 1 / 1024 : flags.has("-m") ? 1024 : flags.has("-g") ? 1024 * 1024 : flags.has("-h") ? null : 1;
    const format = value => unit === null ? humanBytes(value * 1024, 1024) : String(Math.round(value / unit));
    const headings = flags.has("-w") ? "total used free shared buffers cache available" : "total used free shared buff/cache available";
    const lines = [`              ${headings}`, `Mem:      ${format(total)} ${format(used)} ${format(free)} ${format(shared)} ${flags.has("-w") ? `${format(buffers)} ${format(cache)}` : format(buffers + cache)} ${format(available)}`, `Swap:     ${format(2 * 1024 * 1024)} 0 ${format(2 * 1024 * 1024)}`];
    if (flags.has("-l")) lines.push(`Low:      ${format(512 * 1024)} ${format(128 * 1024)} ${format(384 * 1024)}`, `High:     ${format(0)} ${format(0)} ${format(0)}`);
    if (flags.has("-t")) lines.push(`Total:    ${format(10 * 1024 * 1024)} ${format(3.1 * 1024 * 1024)} ${format(6.9 * 1024 * 1024)}`);
    lines.push(`Unit: ${flags.has("-b") ? "bytes" : flags.has("-k") ? "KiB" : flags.has("-m") ? "MiB" : flags.has("-g") ? "GiB" : flags.has("-h") ? "human-readable" : "KiB"}.`);
    return ok(lines.concat("[SIMULATION] Static memory fixture; no host memory was queried."));
  }

  function runUptime(rawArgs) {
    const p = parsedCommand("uptime", rawArgs);
    if (p.error) return fail([...p.error, "도움말: help uptime"]);
    // procps-ng handles -s immediately; when both are present, since output takes precedence.
    if (p.flags.has("-s")) return ok(["2026-11-18 06:16:00 (synthetic boot time)"]);
    if (p.flags.has("-p")) return ok(["up 12 days, 3 hours, 14 minutes"]);
    return ok(["09:30:00 up 12 days, 3:14, 2 users, load average: 0.08, 0.12, 0.10 (SIMULATION)"]);
  }

  function runShell(command, rawArgs, white) {
    const p = parsedCommand(command, rawArgs);
    if (p.error) return fail([...p.error, `도움말: help ${command}`]);
    const { args, flags, options } = p;
    const user = white ? "analyst" : "learner";
    if (command === "pwd") return ok([state.cwd, `Path mode: ${flags.has("-P") ? "physical" : "logical"}; this fixture has no symbolic links.`]);
    if (command === "whoami") return ok([user]);
    if (command === "hostname") {
      if (flags.has("-s")) return ok(["training-target"]);
      if (flags.has("-f")) return ok(["training-target.local"]);
      if (flags.has("-i")) return ok([LAB_IP]);
      if (flags.has("-I")) return ok(["192.0.2.25 2001:db8::25"]);
      return ok(["training-target"]);
    }
    if (command === "uname") {
      const fields = { s: "Linux", n: "training-target", r: "6.8.0-hackhub", v: "#1 SMP PREEMPT_DYNAMIC", m: "x86_64", p: "x86_64", i: "generic", o: "GNU/Linux" };
      if (flags.has("-a")) return ok([[fields.s, fields.n, fields.r, fields.v, fields.m, fields.p, fields.i, fields.o].join(" "), "[SIMULATION] uname values are fixed training metadata."]);
      const selected = Object.entries(fields).filter(([key]) => flags.has(`-${key}`)).map(([, value]) => value);
      return ok([selected.join(" ") || fields.s]);
    }
    if (command === "id") {
      const username = user, uid = white ? 1001 : 1002, gid = 1001, groups = [1001, 27];
      const selectors = ["-u", "-g", "-G"].filter(flag => flags.has(flag));

      if ((flags.has("-n") || flags.has("-r")) && !selectors.length) return fail(["id: -n 또는 -r은 -u, -g, -G 중 하나와 함께 사용해야 합니다."]);
      if (selectors.length) {
        const out = [];
        if (flags.has("-u")) out.push(flags.has("-n") ? username : String(uid));
        if (flags.has("-g")) out.push(flags.has("-n") ? "lab" : String(gid));
        if (flags.has("-G")) out.push(flags.has("-n") ? "lab sudo-sim" : groups.join(" "));
        return ok([out.join(" ")]);
      }
      return ok([`uid=${uid}(${username}) gid=${gid}(lab) groups=${gid}(lab),27(sudo-sim)`]);
    }
    if (command === "history") {
      if (flags.has("-c")) { state.history = []; state.historyCursor = 0; return ok(["History list cleared for this browser session."]); }
      if (options["-d"] !== undefined) {
        const index = Number(options["-d"]) - 1;
        if (!Number.isInteger(index) || index < 0 || index >= state.history.length) return fail(["history: -d OFFSET는 현재 목록의 1부터 시작하는 유효 번호여야 합니다."]);
        state.history.splice(index, 1); return ok([`Deleted history entry ${index + 1}.`]);
      }
      if (options["-s"] !== undefined) { state.history.push(String(options["-s"])); return ok(["Added one in-memory history entry."]); }
      if (options["-p"] !== undefined) {
        const value = String(options["-p"]);
        return ok([value === "!!" ? (state.history.at(-2) || "No previous command") : value]);
      }
      if (flags.has("-a") || flags.has("-n") || flags.has("-r") || flags.has("-w")) return ok(["History file I/O is not available in this browser. The session-only history list remains unchanged."]);
      return ok(state.history.map((line, index) => `${String(index + 1).padStart(4, " ")}  ${line}`).concat(state.history.length ? [] : ["(명령 기록이 없습니다.)"]));
    }
    if (command === "cd") {
      if (args.length > 1) return fail(["cd: too many arguments"]);
      const target = args[0] || (white ? "/home/analyst" : "/home/learner");
      if (target === "-") {
        if (!state.previousCwd) return fail(["cd: 이전 디렉터리 기록이 없습니다."]);
        const current = state.cwd; state.cwd = state.previousCwd; state.previousCwd = current; return ok([state.cwd]);
      }
      const next = normalizeVirtualPath(target);
      if (!Object.prototype.hasOwnProperty.call(VIRTUAL_DIRS, next)) return fail([`cd: ${target}: 가상 디렉터리를 찾을 수 없습니다.`]);
      state.previousCwd = state.cwd; state.cwd = next; return ok([]);
    }
    if (command === "ls" || command === "tree") {
      const targets = args.length ? args.map(value => normalizeVirtualPath(value, state.cwd)) : [state.cwd];
      if (command === "tree" && targets.length > 1) return fail(["tree: 이 학습 프로필은 한 번에 디렉터리 하나만 지원합니다."]);
      const invalid = targets.find(path => !VIRTUAL_DIRS[path]);
      if (invalid) return fail([`${command}: ${invalid}: 가상 디렉터리를 찾을 수 없습니다.`]);
      const target = targets[0];
      const hidden = flags.has("-a");
      if (command === "ls") {
        const walk = path => {
          const entries = listVirtualDir(path, hidden) || [];
          const rows = [];
          if (flags.has("-l")) {
            rows.push(`total ${entries.length}`);
            entries.forEach(name => {
              const size = name.endsWith("/") ? 4096 : 512;
              rows.push(`${name.endsWith("/") ? "drwxr-xr-x" : "-rw-r--r--"} 1 ${user} lab ${flags.has("-h") ? humanBytes(size) : size} Nov 30 09:00 ${name}`);
            });
          } else rows.push(entries.join("  ") || "(empty)");
          if (flags.has("-R")) {
            for (const entry of entries.filter(item => item.endsWith("/"))) {
              const child = normalizeVirtualPath(entry, path);
              if (VIRTUAL_DIRS[child]) rows.push(`${child}:`, ...walk(child));
            }
          }
          return rows;
        };
        return ok(targets.flatMap(path => [`${path}:`, ...walk(path)]));
      }
      const depthLimit = Number(options["-L"] || 3);
      if (!Number.isInteger(depthLimit) || depthLimit < 1 || depthLimit > 4) return fail(["tree: -L은 1~4 정수여야 합니다."]);
      const rows = [target];
      function walk(path, depth) {
        if (depth >= depthLimit) return;
        const entries = listVirtualDir(path, hidden) || [];
        entries.forEach((entry, index) => {
          const last = index === entries.length - 1;
          rows.push(`${"  ".repeat(depth + 1)}${last ? "└── " : "├── "}${entry}`);
          if (entry.endsWith("/")) walk(normalizeVirtualPath(entry, path), depth + 1);
        });
      }
      walk(target, 0); return ok(rows);
    }
    if (["cat", "head", "tail"].includes(command)) {
      if (!args.length) return fail([`${command}: 파일 경로가 필요합니다.`]);
      const n = Number(options["-n"] === undefined ? 10 : options["-n"]);
      if (["head", "tail"].includes(command) && (!Number.isInteger(n) || n < 0 || n > 1000)) return fail([`${command}: -n은 0~1000 정수여야 합니다.`]);
      const output = [];
      let lineCounter = 0;
      for (let fileIndex = 0; fileIndex < args.length; fileIndex++) {
        const rawPath = args[fileIndex];
        const path = normalizeVirtualPath(rawPath, state.cwd);
        const content = virtualFileContents(path);
        if (content === null) return fail([`${command}: ${rawPath}: 가상 파일을 찾을 수 없습니다.`]);
        let rows = content.replace(/\n$/, "").split("\n");
        if (command === "head") rows = rows.slice(0, n);
        if (command === "tail") rows = rows.slice(Math.max(0, rows.length - n));
        if (command === "cat") {
          if (flags.has("-b")) rows = rows.map(line => line.length ? `${String(++lineCounter).padStart(6)}\t${line}` : line);
          else if (flags.has("-n")) rows = rows.map(line => `${String(++lineCounter).padStart(6)}\t${line}`);
          if (flags.has("-A")) rows = rows.map(line => `${line.replace(/\t/g, "^I")}$`);
        } else if (args.length > 1) {
          if (fileIndex) output.push("");
          output.push(`==> ${rawPath} <==`);
        }
        output.push(...rows);
      }
      return ok(output);
    }
    if (command === "date") {
      if (flags.has("-s")) return fail(["date -s: 시스템 시각 변경은 HACKHUB의 읽기 전용 환경에서 비활성화되어 있습니다."]);
      const fmtToken = args.find(item => item.startsWith("+") && item.length > 1);
      const utc = flags.has("-u");
      const parseTrainingDate = raw => {
        const value = String(raw).trim().toLowerCase();
        if (value === "yesterday" || value === "tomorrow") {
          const parsed = new Date(DOC_DATE.getTime());
          parsed.setUTCDate(parsed.getUTCDate() + (value === "yesterday" ? -1 : 1));
          return parsed;
        }
        const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
        if (!match) return null;
        const [, yearText, monthText, dayText] = match;
        const year = Number(yearText), month = Number(monthText), day = Number(dayText);
        const check = new Date(Date.UTC(year, month - 1, day));
        if (check.getUTCFullYear() !== year || check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day) return null;
        return new Date(Date.UTC(year, month - 1, day, 0, 0) - (utc ? 0 : 9 * 3600000));
      };
      const renderDate = dateValue => {
        const local = new Date(dateValue.getTime() + (utc ? 0 : 9 * 3600000));
        const pad = n => String(n).padStart(2, "0");
        const year = local.getUTCFullYear(), month = local.getUTCMonth(), day = local.getUTCDate();
        const shortDays = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const longDays = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
        const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        if (flags.has("-I")) return `${year}-${pad(month + 1)}-${pad(day)}`;
        if (flags.has("-R")) return `${shortDays[local.getUTCDay()]}, ${pad(day)} ${months[month]} ${year} ${pad(local.getUTCHours())}:${pad(local.getUTCMinutes())}:${pad(local.getUTCSeconds())} ${utc ? "+0000" : "+0900"}`;
        if (fmtToken) {
          const replacements = { Y: String(year), y: String(year).slice(-2), m: pad(month + 1), d: pad(day), H: pad(local.getUTCHours()), M: pad(local.getUTCMinutes()), S: pad(local.getUTCSeconds()), F: `${year}-${pad(month + 1)}-${pad(day)}`, T: `${pad(local.getUTCHours())}:${pad(local.getUTCMinutes())}:${pad(local.getUTCSeconds())}`, R: `${pad(local.getUTCHours())}:${pad(local.getUTCMinutes())}`, A: longDays[local.getUTCDay()], a: shortDays[local.getUTCDay()], b: months[month], Z: utc ? "UTC" : "KST", z: utc ? "+0000" : "+0900", "%": "%" };
          return fmtToken.slice(1).replace(/%([YymdHMSFTRAabZz%])/g, (_, code) => replacements[code] ?? `%${code}`);
        }
        return `${shortDays[local.getUTCDay()]} ${months[month]} ${pad(day)} ${pad(local.getUTCHours())}:${pad(local.getUTCMinutes())}:${pad(local.getUTCSeconds())} ${utc ? "UTC" : "KST"} ${year}`;
      };
      let date = new Date(DOC_DATE.getTime());
      if (options["-d"]) {
        const parsed = parseTrainingDate(options["-d"]);
        if (!parsed) return fail([`date: 이 가상 엔진에서 지원하지 않는 -d 날짜 '${options["-d"]}'. 지원: yesterday, tomorrow, YYYY-MM-DD`]);
        date = parsed;
      }
      if (options["-r"]) {
        const path = normalizeVirtualPath(options["-r"]);
        if (!virtualFileContents(path)) return fail([`date: ${options["-r"]}: 가상 파일이 없습니다.`]);
        date = new Date(Date.UTC(2026, 10, 30, 0, 12));
      }
      if (flags.has("-f")) {
        const path = normalizeVirtualPath(options["-f"]);
        const content = virtualFileContents(path);
        if (!content) return fail([`date: ${options["-f"]}: 가상 날짜 파일이 없습니다.`]);
        const values = content.split("\n").map(line => line.trim()).filter(Boolean);
        const dates = [];
        for (const value of values) {
          const parsed = parseTrainingDate(value);
          if (!parsed) return fail([`date: ${options["-f"]}: 잘못된 날짜 '${value}'`]);
          dates.push(renderDate(parsed));
        }
        return ok(dates);
      }
      return ok([renderDate(date)]);
    }
    if (command === "echo") return ok([args.join(" ")]);
    return null;
  }


  function runWebObservation(command, rawArgs) {
    const p = parsedCommand(command, rawArgs);
    if (p.error) return fail([...p.error, `도움말: help ${command}`]);
    const { args, flags } = p;
    const host = args.find(item => !item.startsWith("-")) || LAB_HOST;
    if (!VALID_HOSTS.has(host)) return fail([`${command}: '${host}'은 이 브라우저의 로컬 웹 fixture에 없습니다.`]);
    const sections = command === "fingerprint"
      ? { headers: ["Server header: nginx (sample)", "Framework header: not disclosed", "X-Powered-By: absent"], tls: ["TLS: 1.2 / 1.3 enabled · certificate fixture present"] }
      : { headers: ["Server: nginx (sample)", "X-Frame-Options: MISSING", "Content-Security-Policy: MISSING", "X-Content-Type-Options: nosniff"], tls: ["TLS: 1.2 / 1.3 enabled · HSTS missing (fixture)"], cookies: ["Set-Cookie: session=REDACTED; Secure; HttpOnly; SameSite=Lax"] };
    if (flags.has("--summary")) return ok([`[${command.toUpperCase()} SUMMARY] ${host}`, "Web: nginx · TLS: enabled · CSP missing · cookies Secure/HttpOnly (sample)", "Only stored fixture observations are summarized."]);
    const selected = Object.keys(sections).filter(key => flags.has(`--${key}`));
    const requested = selected.length ? selected : Object.keys(sections);
    const lines = [`[${command.toUpperCase()}] ${host} (LOCAL FIXTURE)`];
    requested.forEach(key => lines.push(...sections[key]));
    lines.push("No remote fingerprinting request or HTTP/TLS connection was made.");
    return ok(lines);
  }

  // The command list distinguishes supported native-style commands from HACKHUB built-ins.
  function runV11(raw, white) {
    if (/(^|\s)(?:\||&&|\|\||;|>|<)(?:\s|$)/.test(String(raw))) return fail(["이 가상 터미널은 파이프·명령 연결·입출력 리디렉션을 실행하지 않습니다.", "명령 하나씩 입력하세요."]);
    const tokens = tokenize(raw);
    const command = (tokens[0] || "").toLowerCase();
    const rawArgs = tokens.slice(1);
    if (!command || ["help", "man", "clear"].includes(command)) return null;
    if (command === "nmap" && rawArgs.length === 0) return ok(formatCommandHelp("nmap"));
    if (rawArgs.includes("--help") || (command === "nmap" && rawArgs.includes("-h"))) return ok(formatCommandHelp(command));
    if (command === "ip") return runIp(rawArgs, white);
    if (command === "nmap") return runNmap(rawArgs, white);
    if (command === "ss" || command === "netstat") return runSockets(command, rawArgs);
    if (command === "ping") return runPing(rawArgs);
    if (command === "traceroute") return runTraceroute(rawArgs);
    if (command === "dig") return runDig(rawArgs);
    if (command === "host" || command === "nslookup") return runHostOrNslookup(command, rawArgs);
    if (command === "whois") return runWhois(rawArgs);
    if (command === "curl") return runCurl(rawArgs);
    if (command === "fingerprint" || command === "webobserve") return runWebObservation(command, rawArgs);
    if (command === "journalctl") return runJournalctl(rawArgs);
    if (command === "grep") return runGrep(rawArgs);
    if (command === "ufw") return runUfw(rawArgs);
    if (command === "iptables") return runIptables(rawArgs);
    if (command === "ps") return runPs(rawArgs);
    if (command === "lsof") return runLsof(rawArgs);
    if (command === "systemctl") return runSystemctl(rawArgs);
    if (command === "last") return runLast(rawArgs);
    if (command === "who") return runWho(rawArgs);
    if (command === "df") return runDf(rawArgs);
    if (command === "free") return runFree(rawArgs);
    if (command === "uptime") return runUptime(rawArgs);
    if (["pwd", "whoami", "hostname", "uname", "id", "history", "cd", "ls", "tree", "cat", "head", "tail", "date", "echo"].includes(command)) return runShell(command, rawArgs, white);
    return null;
  }

  runSimulatedCommandCore = function (raw, white) {
    const handled = runV11(raw, white);
    return handled === null ? originalCore(raw, white) : handled;
  };

  // Add more accurate shell builtin descriptions and command identity to the existing catalog.
  const shellWhite = COMMANDS_WHITE;
  shellWhite.forEach(item => {
    if (item.name === "history") item.desc = "현재 브라우저 세션 명령 기록 표시/관리";
    if (item.name === "date") item.desc = "고정된 훈련 시계의 읽기 전용 표시";
  });

  // Reset newly added state when switching learning paths.
  const oldResetAssessment = resetAssessment;
  resetAssessment = function () {
    oldResetAssessment();
    state.previousCwd = null;
    state.assessmentParts = {
      web: new Set(), tls: new Set(), access: new Set(), input: new Set(), api: new Set(),
      evidence: new Map(), findings: new Map(), remediation: new Map(), retests: new Map()
    };
  };
  oldResetAssessment();

  // Update the shell prompt after cd and add local state fields for report generation.
  if (!state.assessmentParts) state.assessmentParts = { web: new Set(), tls: new Set(), access: new Set(), input: new Set(), api: new Set(), evidence: new Map(), findings: new Map(), remediation: new Map(), retests: new Map() };

  console.info("HACKHUB LAB v11 command engine loaded: static fixtures only.");
})();
