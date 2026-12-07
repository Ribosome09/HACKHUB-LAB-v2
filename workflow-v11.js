/*
 * HACKHUB LAB v11 workflow validation layer.
 * Assessment commands are proprietary HACKHUB training commands, not Linux utilities.
 * All findings and evidence are synthetic and remain in browser memory.
 */
(function () {
  "use strict";

  const previousCore = runSimulatedCommandCore;
  const ok = lines => ({ lines, error: false });
  const fail = lines => ({ lines, error: true });
  const LEVELS = new Set(["info", "low", "medium", "high", "critical"]);
  const CANDIDATES = {
    "WEB-001": { category: "web", severity: "medium", title: "Content-Security-Policy header missing", source: "headers", retest: "headers", impact: "브라우저 측 콘텐츠 정책이 의도보다 약할 수 있음" },
    "AUTH-001": { category: "auth", severity: "medium", title: "MFA coverage gap", source: "config", retest: "auth", impact: "일부 계정에 다중 인증 보호가 적용되지 않을 수 있음" },
    "SVC-001": { category: "service", severity: "high", title: "Legacy service owner not confirmed", source: "logs", retest: "service", impact: "서비스 소유자와 외부 노출 필요성 확인이 필요함" },
    "TLS-001": { category: "tls", severity: "low", title: "Certificate expiry tracking needs evidence", source: "config", retest: "tls", impact: "인증서 만료 관리 절차의 증거가 부족함" }
  };

  function freshParts() {
    return {
      web: new Set(), tls: new Set(), access: new Set(), input: new Set(), api: new Set(),
      evidence: new Map(), findings: new Map(), remediation: new Map(), retests: new Map()
    };
  }
  function parts() {
    if (!state.assessmentParts) state.assessmentParts = freshParts();
    for (const key of ["web", "tls", "access", "input", "api"]) if (!(state.assessmentParts[key] instanceof Set)) state.assessmentParts[key] = new Set();
    for (const key of ["evidence", "findings", "remediation", "retests"]) if (!(state.assessmentParts[key] instanceof Map)) state.assessmentParts[key] = new Map();
    return state.assessmentParts;
  }
  function parsed(raw, command) {
    const tokens = tokenize(raw);
    const result = parseCommandOptions(command, tokens.slice(1));
    return {
      tokens, args: result.positionals || [], options: result.values || {},
      flags: new Set((result.options || []).map(item => item.flag)), errors: result.errors || []
    };
  }
  function validateValue(value, allowed, label) {
    if (value === undefined) return null;
    return allowed.includes(String(value).toLowerCase()) ? null : `${label}: 지원 값은 ${allowed.join(", ")} 입니다.`;
  }
  function prerequisites(list) {
    const missing = list.filter(([okFlag]) => !okFlag).map(([, label]) => label);
    return missing;
  }
  function runAuditSection(command, raw) {
    const p = parsed(raw, command), { options, flags } = p;
    if (p.errors.length) return fail(p.errors);
    const a = state.assessment, d = parts();

    const configs = {
      "web-audit": {
        set: "web", bool: "webReviewed", items: ["headers", "cookies", "forms", "api"],
        dependencies: [[a.servicesReviewed, "service-review"]],
        descriptions: {
          headers: "Headers: X-Content-Type-Options present · CSP missing · Referrer-Policy review",
          cookies: "Cookies: Secure present · HttpOnly present · SameSite=Lax sample",
          forms: "Forms: server-side validation and context-aware output encoding require evidence; no payload submitted",
          api: "API: sample role/object-ownership boundary requires a negative authorization review using an approved test account"
        }
      },
      "tls-audit": {
        set: "tls", bool: "tlsReviewed", items: ["certificate", "protocols", "ciphers"],
        dependencies: [[a.webReviewed, "web-audit (all checks)"]],
        descriptions: {
          certificate: "Certificate: training certificate · issuer, SAN, key use and expiry tracking reviewed",
          protocols: "Protocols: TLS 1.2 enabled · TLS 1.3 enabled · TLS 1.0/1.1 disabled (sample)",
          ciphers: "Cipher suites: no weak suite in fixture · forward-secrecy policy reviewed"
        }
      },
      "access-review": {
        set: "access", bool: "accessReviewed", items: ["roles", "sessions", "mfa"],
        dependencies: [[a.tlsReviewed, "tls-audit (all checks)"]],
        descriptions: {
          roles: "Roles: viewer / analyst / administrator · least-privilege matrix and deny-by-default policy",
          sessions: "Sessions: idle timeout 30 minutes · rotation, invalidation and logout lifecycle",
          mfa: "MFA: 82% coverage (sample) · remaining accounts require policy review"
        }
      },
      "input-review": {
        set: "input", bool: "inputReviewed", items: ["encoding", "validation", "errors"],
        dependencies: [[a.accessReviewed, "access-review (all checks)"]],
        descriptions: {
          encoding: "Output encoding: context-aware HTML / attribute / URL encoding policy",
          validation: "Server-side validation: required at every trust boundary; allow-list and canonicalization policy reviewed",
          errors: "Error handling: stack traces, secrets and internal paths must not be exposed"
        }
      },
      "api-review": {
        set: "api", bool: "apiReviewed", items: ["roles", "ownership", "workflow"],
        dependencies: [[a.accessReviewed, "access-review (all checks)"], [a.inputReviewed, "input-review (all checks)"]],
        descriptions: {
          roles: "Roles: viewer / analyst / administrator · endpoint-level authorization matrix",
          ownership: "Object ownership: owner and tenant boundary must be enforced server-side",
          workflow: "Business workflow: allowed state transitions, duplicate submission and replay-safe design reviewed"
        }
      }
    };
    const cfg = configs[command];
    const profileKey = command === "tls-audit" ? "--profile" : "--profile";
    const profileErr = validateValue(options[profileKey], ["baseline", command === "web-audit" || command === "input-review" || command === "api-review" ? "owasp" : "strict"], "--profile");
    if (profileErr) return fail([profileErr]);
    if (command === "tls-audit") {
      const host = options["--host"] || p.args[0] || LAB_HOST;
      if (![LAB_HOST, "local", "localhost"].includes(host)) return fail([`tls-audit: 허용되지 않은 대상 '${host}'. 승인된 training fixture만 지원합니다.`]);
    }
    const missing = prerequisites(cfg.dependencies);
    if (missing.length) return fail([`${command}: 선행 점검이 완료되지 않았습니다.`, `먼저 완료: ${missing.join(" → ")}`]);

    const selected = cfg.items.filter(item => flags.has(`--${item}`));
    const requested = selected.length ? selected : cfg.items;
    requested.forEach(item => d[cfg.set].add(item));
    const complete = cfg.items.every(item => d[cfg.set].has(item));
    a[cfg.bool] = complete;
    const rows = [
      `[${command.toUpperCase()}] SYNTHETIC READ-ONLY REVIEW`,
      `Selected checks: ${requested.join(", ")}`,
      ...requested.map(item => cfg.descriptions[item]),
      `Coverage: ${d[cfg.set].size}/${cfg.items.length} checks`,
      complete ? "[PASS] 이 점검 분야의 필수 항목이 모두 완료되었습니다." : ` [PARTIAL] 남은 항목: ${cfg.items.filter(item => !d[cfg.set].has(item)).join(", ")}`,
      "[SIMULATION] 외부 요청, 로그인, 데이터 변경이나 페이로드 전송은 수행하지 않았습니다."
    ];
    return ok(rows);
  }

  function assessmentStatus(raw) {
    const p = parsed(raw, "assessment-status");
    if (p.errors.length) return fail(p.errors);
    const a = state.assessment, d = parts();
    const mark = value => value ? "[DONE]" : "[TODO]";
    const summary = [
      "[AUTHORIZED ASSESSMENT STATUS]",
      `authorization / scope   ${mark(a.scopeApproved)}`,
      `asset / network review  ${mark(a.assetsReviewed && a.networkReviewed)}`,
      `service review          ${mark(a.servicesReviewed && a.nmapReviewed)}`,
      `web / TLS               ${mark(a.webReviewed && a.tlsReviewed)}`,
      `identity / input / API  ${mark(a.accessReviewed && a.inputReviewed && a.apiReviewed)}`,
      `vulnerability triage    ${mark(a.vulnerabilityReviewed)}`,
      `findings / evidence     ${d.findings.size} / ${d.evidence.size}`,
      `remediation / retest    ${d.remediation.size} / ${[...d.retests.values()].filter(x => x.status === "fixture-passed").length}`,
      `final report            ${mark(a.reportGenerated)}`
    ];
    if (!p.flags.has("--verbose")) return ok([...summary, "Use assessment-status --verbose for per-check detail."]);
    return ok([...summary, "", `web checks                 ${d.web.size}/4`, `TLS checks                 ${d.tls.size}/3`, `identity checks            ${d.access.size}/3`, `input checks               ${d.input.size}/3`, `API checks                 ${d.api.size}/3`, ...[...d.findings.values()].map(f => `finding ${f.id}: evidence=${d.evidence.has(f.id)} remediation=${d.remediation.has(f.id)} retest=${d.retests.get(f.id)?.status || "pending"}`), "State is stored only in this browser session."]);
  }

  function vulnReview(raw) {
    const p = parsed(raw, "vuln-review"), { options } = p;
    if (p.errors.length) return fail(p.errors);
    const a = state.assessment;
    const required = [
      [a.scopeApproved, "scope-check"], [a.assetsReviewed, "asset-inventory"],
      [a.servicesReviewed && a.nmapReviewed, "nmap / service-review"],
      [a.webReviewed, "web-audit (all checks)"], [a.tlsReviewed, "tls-audit (all checks)"],
      [a.accessReviewed, "access-review (all checks)"], [a.inputReviewed, "input-review (all checks)"],
      [a.apiReviewed, "api-review (all checks)"]
    ];
    const missing = prerequisites(required);
    if (missing.length) return fail(["vuln-review: 모든 기초 점검이 완료된 뒤 후보를 분류할 수 있습니다.", `남은 단계: ${missing.join(" → ")}`]);
    const profileError = validateValue(options["--profile"], ["baseline", "owasp"], "--profile");
    const categoryError = validateValue(options["--category"], ["web", "auth", "service", "tls"], "--category");
    const severityError = validateValue(options["--severity"], ["low", "medium", "high", "critical"], "--severity");
    if (profileError || categoryError || severityError) return fail([profileError || categoryError || severityError]);
    const findings = Object.entries(CANDIDATES).filter(([, item]) => (!options["--category"] || item.category === options["--category"]) && (!options["--severity"] || item.severity === options["--severity"]));
    a.vulnerabilityReviewed = true;
    const profile = String(options["--profile"] || "baseline").toLowerCase();
    return ok([
      "[VULNERABILITY TRIAGE] STATIC EVIDENCE ONLY",
      `Review profile: ${profile === "owasp" ? "OWASP-oriented taxonomy mapping" : "baseline configuration and risk triage"}`,
      ...findings.map(([id, item]) => `${id} · ${item.title} · ${item.severity.toUpperCase()} candidate`),
      `Candidates shown: ${findings.length} · category=${options["--category"] || "all"} · severity=${options["--severity"] || "all"}`,
      "Candidate ≠ confirmed vulnerability. Impact and reproducibility require evidence review within the approved scope.",
      "[SIMULATION] No exploit, credential test, or destructive request was performed."
    ]);
  }

  function evidenceCollect(raw) {
    const p = parsed(raw, "evidence-collect"), { options, flags } = p, a = state.assessment, d = parts();
    if (p.errors.length) return fail(p.errors);
    if (!a.vulnerabilityReviewed) return fail(["먼저 vuln-review로 후보를 분류하세요."]);
    const id = options["--finding"];
    if (!id || !CANDIDATES[id]) return fail(["evidence-collect: 알려진 후보 ID가 필요합니다.", "사용 가능: WEB-001, AUTH-001, SVC-001, TLS-001"]);
    const source = options["--source"] || CANDIDATES[id].source;
    if (source !== CANDIDATES[id].source) return fail([`${id}: expected evidence source is ${CANDIDATES[id].source}; mismatched sources are not accepted.`]);
    if (!["headers", "config", "logs"].includes(source)) return fail(["--source는 headers, config, logs 중 하나여야 합니다."]);
    const record = { id, source, redacted: flags.has("--redact"), timestamp: new Date().toISOString(), digest: `SHA256:TRAINING-${id}` };
    d.evidence.set(id, record);
    a.evidenceCollected = d.evidence.size > 0;
    return ok([
      `[EVIDENCE] ${id}`,
      `Source: ${source} synthetic fixture`,
      `Redaction: ${record.redacted ? "enabled" : "no sensitive value exists in this fixture"}`,
      `Timestamp: ${record.timestamp}`,
      `Integrity marker: ${record.digest} (illustrative only)`,
      "[PASS] 증거 메타데이터를 브라우저 세션에 기록했습니다. 실제 파일이나 로그는 읽지 않았습니다."
    ]);
  }

  function findingAdd(raw) {
    const p = parsed(raw, "finding-add"), { options } = p, a = state.assessment, d = parts();
    if (p.errors.length) return fail(p.errors);
    const id = options["--id"], severity = String(options["--severity"] || "").toLowerCase();
    if (!id || !CANDIDATES[id]) return fail(["finding-add: 후보 ID가 필요합니다. 사용 가능: WEB-001, AUTH-001, SVC-001, TLS-001"]);
    if (!d.evidence.has(id)) return fail([`${id}: 등록된 증거가 없습니다. evidence-collect --finding ${id}를 먼저 실행하세요.`]);
    if (!LEVELS.has(severity)) return fail(["--severity는 info, low, medium, high, critical 중 하나여야 합니다."]);
    if (d.findings.has(id)) return fail([`${id}: 이미 등록된 finding입니다. 중복 등록은 허용하지 않습니다.`]);
    const candidate = CANDIDATES[id];
    const title = options["--title"] || candidate.title;
    const record = { id, severity, title, category: candidate.category, impact: candidate.impact, evidenceId: id, status: "open" };
    d.findings.set(id, record);
    a.findingCreated = d.findings.size > 0;
    return ok([
      `[FINDING CREATED] ${id}`,
      `Title: ${title}`,
      `Severity: ${severity.toUpperCase()} · Candidate baseline: ${candidate.severity.toUpperCase()}`,
      `Impact: ${candidate.impact}`,
      `Evidence: ${id}`,
      "[PASS] 발견 사항을 추적 가능한 항목으로 등록했습니다. 심각도는 분석자가 근거에 따라 결정해야 합니다."
    ]);
  }

  function remediationPlan(raw) {
    const p = parsed(raw, "remediation-plan"), { options } = p, a = state.assessment, d = parts();
    if (p.errors.length) return fail(p.errors);
    const id = options["--finding"];
    const finding = d.findings.get(id);
    if (!finding) return fail(["remediation-plan: 등록된 finding ID가 필요합니다.", "finding-add를 먼저 실행하세요."]);
    if (!d.evidence.has(id)) return fail([`${id}: 연결된 증거 기록이 없습니다.`]);
    const owner = options["--owner"] || (finding.category === "auth" ? "identity" : finding.category === "service" ? "platform" : "appsec");
    const priority = String(options["--priority"] || (finding.severity === "critical" || finding.severity === "high" ? "P1" : finding.severity === "medium" ? "P2" : "P3")).toUpperCase();
    if (!["appsec", "platform", "identity"].includes(owner)) return fail(["--owner는 appsec, platform, identity 중 하나여야 합니다."]);
    if (!["P1", "P2", "P3"].includes(priority)) return fail(["--priority는 P1, P2, P3 중 하나여야 합니다."]);
    const actions = {
      web: "정책 요구사항에 맞는 보안 헤더를 정의하고 테스트 환경에서 회귀 확인",
      auth: "MFA 적용 범위와 예외 승인 절차를 확인하고 정책을 개선",
      service: "서비스 소유자·업무 필요성·관리망 접근 정책을 확인",
      tls: "인증서 만료 모니터링과 갱신 책임자를 문서화"
    };
    d.remediation.set(id, { id, owner, priority, action: actions[finding.category], status: "planned" });
    a.remediationPlanned = d.remediation.size > 0;
    return ok([
      `[REMEDIATION PLAN] ${id}`,
      `Owner: ${owner} · Priority: ${priority}`,
      `Action: ${actions[finding.category]}`,
      "Acceptance: the same finding must pass a retest using an equivalent check.",
      "[PASS] 개선 계획을 등록했습니다. 실제 서비스 설정은 변경하지 않았습니다."
    ]);
  }

  function retest(raw) {
    const p = parsed(raw, "retest"), { options, flags } = p, a = state.assessment, d = parts();
    if (p.errors.length) return fail(p.errors);
    const id = options["--finding"], finding = d.findings.get(id), plan = d.remediation.get(id);
    if (!finding) return fail(["retest: 등록된 finding ID가 필요합니다."]);
    if (!plan) return fail([`${id}: 개선 계획이 없습니다. remediation-plan --finding ${id}를 먼저 실행하세요.`]);
    const expected = CANDIDATES[id].retest;
    const check = options["--check"] || expected;
    if (check !== expected) return fail([`${id}: 이 finding의 대응 점검은 '${expected}'입니다. --check ${expected}를 사용하세요.`]);
    const result = { id, check, status: "fixture-passed", regression: flags.has("--regression"), timestamp: new Date().toISOString(), evidenceType: "synthetic-clean-fixture" };
    d.retests.set(id, result);
    finding.status = "reference-fixture-match-only";
    a.retestPassed = [...d.findings.keys()].every(key => d.retests.get(key)?.status === "fixture-passed");
    return ok([
      `[RETEST] ${id}`,
      `Check: ${check} · regression=${result.regression ? "included" : "not requested"}`,
      "Result: clean reference fixture contains the expected control; the changed target was not re-measured",
      "Status: FIXTURE PASS - NOT A REAL REMEDIATION VERIFICATION",
      "[PASS] 같은 finding ID와 연결된 개선 계획을 기준으로 재점검했습니다. 실제 서비스에는 접근하지 않았습니다."
    ]);
  }

  function assessmentReport(raw) {
    const p = parsed(raw, "report"), { options, flags } = p, a = state.assessment, d = parts();
    if (p.errors.length) return fail(p.errors);
    const format = String(options["--format"] || "text").toLowerCase();
    if (!["text", "markdown", "json"].includes(format)) return fail(["report --format은 text, markdown, json 중 하나여야 합니다."]);
    const missing = [];
    if (!a.scopeApproved) missing.push("scope-check");
    if (!a.assetsReviewed) missing.push("asset-inventory");
    if (!a.networkReviewed) missing.push("ip address review");
    if (!a.nmapReviewed || !a.servicesReviewed) missing.push("nmap -sV / service-review");
    for (const [key, label, count] of [["web", "web-audit", 4], ["tls", "tls-audit", 3], ["access", "access-review", 3], ["input", "input-review", 3], ["api", "api-review", 3]]) if (d[key].size !== count) missing.push(`${label} (${d[key].size}/${count})`);
    if (!a.vulnerabilityReviewed) missing.push("vuln-review");
    if (!d.findings.size) missing.push("finding-add");
    for (const id of d.findings.keys()) {
      if (!d.evidence.has(id)) missing.push(`evidence-collect ${id}`);
      if (!d.remediation.has(id)) missing.push(`remediation-plan ${id}`);
      if (d.retests.get(id)?.status !== "fixture-passed") missing.push(`retest ${id}`);
    }
    if (missing.length) return fail(["최종 보고서를 생성할 수 없습니다. 다음 항목이 완료되지 않았습니다.", ...missing.map(item => ` - ${item}`), "assessment-status --verbose로 세부 진행 상태를 확인하세요."]);

    const report = {
      title: "HACKHUB LAB — Authorized Security Assessment Report",
      target: `${LAB_HOST} (${LAB_IP})`,
      authorization: "Approved synthetic training scope",
      methodology: ["asset inventory", "network and service review", "web configuration", "TLS", "identity and access", "input validation", "API and business logic", "static evidence triage", "remediation and retest"],
      findings: [...d.findings.values()].map(f => ({ id: f.id, title: f.title, severity: f.severity, category: f.category, impact: f.impact, evidence: d.evidence.get(f.id), remediation: d.remediation.get(f.id), retest: d.retests.get(f.id) })),
      limitations: "All output is synthetic. No network traffic, HTTP/DNS requests, scans, credentials, exploit payloads, operating-system commands, or real file access were used."
    };
    a.reportGenerated = true;
    if (format === "json") return ok([JSON.stringify(report, null, 2)]);
    if (format === "markdown") {
      const lines = [
        "# HACKHUB LAB — Security Assessment Report", "", `- **Target:** ${report.target}`, `- **Authorization:** ${report.authorization}`, "",
        "## Methodology", ...report.methodology.map(item => `- ${item}`), "", "## Findings"
      ];
      report.findings.forEach(f => lines.push(`### ${f.id} — ${f.title}`, `- Severity: ${f.severity.toUpperCase()}`, `- Category: ${f.category}`, `- Impact: ${f.impact}`, `- Evidence: ${f.evidence.source} · ${f.evidence.digest}`, `- Remediation owner: ${f.remediation.owner} · ${f.remediation.priority}`, `- Retest: ${f.retest.status.toUpperCase()}`, ""));
      lines.push("## Limitations", report.limitations, "", "[PASS] Markdown report generated in browser memory.");
      return ok(lines);
    }
    const lines = ["[FINAL PENETRATION TEST REPORT] HACKHUB LAB", `Target: ${report.target}`, `Authorization: ${report.authorization}`, `Method: ${report.methodology.join(" · ")}`, "Findings:"];
    report.findings.forEach(f => lines.push(`${f.id} · ${f.title} · ${f.severity.toUpperCase()} · retest ${f.retest.status.toUpperCase()}`));
    if (flags.has("--include-evidence")) lines.push(...report.findings.map(f => `Evidence ${f.id}: ${f.evidence.source} · ${f.evidence.digest} · redacted=${f.evidence.redacted}`));
    if (flags.has("--include-limitations") || !flags.has("--include-evidence")) lines.push(`Limitations: ${report.limitations}`);
    lines.push("[PASS] Report generated in browser memory.");
    return ok(lines);
  }

  function runBaseWhite(raw, command) {
    const p = parsed(raw, command);
    if (p.errors.length) return fail(p.errors);
    if (command === "scope-check") {
      const target = p.options["--target"] || p.args[0] || LAB_HOST;
      const approval = String(p.options["--approval"] || "").toLowerCase();
      if (target !== LAB_HOST) return fail([`scope-check: 허용된 훈련 대상은 ${LAB_HOST}입니다.`]);
      if (approval !== "approved") return fail(["scope-check: --approval approved가 필요합니다."]);
      const ticket = p.options["--ticket"];
      if (ticket && !/^[A-Za-z0-9._-]{3,40}$/.test(String(ticket))) return fail(["scope-check: --ticket은 영문·숫자·._- 조합 3~40자여야 합니다."]);
      return previousCore(raw, true);
    }
    if (command === "asset-inventory") {
      const scope = String(p.options["--scope"] || "approved").toLowerCase();
      const format = String(p.options["--format"] || "table").toLowerCase();
      if (!["approved", "training"].includes(scope)) return fail(["asset-inventory --scope는 approved 또는 training이어야 합니다."]);
      if (!["table", "json", "csv"].includes(format)) return fail(["asset-inventory --format은 table, json, csv 중 하나여야 합니다."]);
      return previousCore(raw, true);
    }
    if (command === "service-review") {
      const profile = String(p.options["--profile"] || "baseline").toLowerCase();
      if (!["baseline", "strict"].includes(profile)) return fail(["service-review --profile은 baseline 또는 strict이어야 합니다."]);
      const base = previousCore(raw, true);
      if (base?.error || profile !== "strict") return base;
      return ok([...base.lines, "Strict profile: owner approval, management-plane exposure, unused service exception and process ownership require explicit evidence."]);
    }
    return null;
  }

  function runWhiteWorkflow(raw, command) {
    if (["scope-check", "asset-inventory", "service-review"].includes(command)) return runBaseWhite(raw, command);
    if (command === "web-audit" || command === "tls-audit" || command === "access-review" || command === "input-review" || command === "api-review") return runAuditSection(command, raw);
    if (command === "vuln-review") return vulnReview(raw);
    if (command === "evidence-collect") return evidenceCollect(raw);
    if (command === "finding-add") return findingAdd(raw);
    if (command === "remediation-plan") return remediationPlan(raw);
    if (command === "retest") return retest(raw);
    if (command === "report") return assessmentReport(raw);
    if (command === "assessment-status") return assessmentStatus(raw);
    return null;
  }

  runSimulatedCommandCore = function (raw, white) {
    const tokens = tokenize(raw);
    const command = (tokens[0] || "").toLowerCase();
    if (white) {
      const result = runWhiteWorkflow(raw, command);
      if (result !== null) return result;
    }
    // Black-path report supports real output-format choices while retaining the original state gate.
    if (!white && command === "report") {
      const p = parsed(raw, "report");
      if (p.errors.length) return fail(p.errors);
      const format = String(p.options["--format"] || "text").toLowerCase();
      if (!["text", "markdown", "json"].includes(format)) return fail(["report --format은 text, markdown, json 중 하나여야 합니다."]);
      const base = previousCore(raw, white);
      if (base?.error || format !== "markdown") return base;
      const text = base.lines.map(line => line.startsWith("[") ? line : `- ${line}`);
      return ok(["# System Intrusion Analysis Report", "", ...text]);
    }
    return previousCore(raw, white);
  };

  // Give the custom HACKHUB commands accurate descriptions. These commands are not Linux utilities.
  COMMAND_DESCRIPTIONS["web-audit"] = "HACKHUB 전용: 웹 헤더·쿠키·폼·API 구성 검토";
  COMMAND_DESCRIPTIONS["tls-audit"] = "HACKHUB 전용: 인증서·프로토콜·암호군 검토";
  COMMAND_DESCRIPTIONS["access-review"] = "HACKHUB 전용: 역할·세션·MFA 검토";
  COMMAND_DESCRIPTIONS["input-review"] = "HACKHUB 전용: 입력 검증·출력 인코딩·오류 처리 검토";
  COMMAND_DESCRIPTIONS["api-review"] = "HACKHUB 전용: API 역할·소유권·업무 흐름 검토";
  COMMAND_DESCRIPTIONS["vuln-review"] = "HACKHUB 전용: 정적 증거 기반 취약점 후보 분류";
  COMMAND_DESCRIPTIONS["evidence-collect"] = "HACKHUB 전용: 가상 증거 메타데이터 등록";
  COMMAND_DESCRIPTIONS["finding-add"] = "HACKHUB 전용: 취약점 발견 사항 등록";
  COMMAND_DESCRIPTIONS["remediation-plan"] = "HACKHUB 전용: 개선 계획 등록";
  COMMAND_DESCRIPTIONS["retest"] = "HACKHUB 전용: 동일 finding의 가상 재점검";
  COMMAND_DESCRIPTIONS["assessment-status"] = "HACKHUB 전용: 점검 분야별 완료 상태 확인";

  console.info("HACKHUB LAB v11 workflow engine loaded.");
})();
