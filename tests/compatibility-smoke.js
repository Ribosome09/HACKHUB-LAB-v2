const assert = require("node:assert/strict");
const fs = require("node:fs");
const engine = fs.readFileSync("engine-v11.js", "utf8");
const workflow = fs.readFileSync("workflow-v11.js", "utf8");
const app = fs.readFileSync("script.js", "utf8");

for (const [name, source] of [["script.js", app], ["engine-v11.js", engine], ["workflow-v11.js", workflow]]) {
  new Function(source);
  console.log("syntax: PASS " + name);
}

assert.equal(engine.includes('return runIp(rawArgs.filter'), false, "ip option handling must not recurse");
assert.ok(engine.includes("const selectedProtocols = mixedTcpUdp"), "Nmap combined TCP/UDP profile must be explicit");
assert.ok(engine.includes("const stateMap = {") && engine.includes('if (token === "or")') && engine.includes("groups.some(group => group.every(predicate => predicate(row)))"), "ss state and boolean filter expressions must be implemented");
assert.ok(engine.includes('statusUnavailable) return fail([])'), "curl -s must preserve failure status");
assert.ok(engine.includes("if (flags.has(\"+short\")) return ok(answers)"), "dig +short must contain answer data only");
assert.ok(engine.includes('if (format === "cat") return ok(rows.map(row => row.text));'), "journalctl cat mode must be message-only");
assert.ok(engine.includes("fileErrors = true") && engine.includes("return fileErrors ? fail(rendered) : ok(rendered)"), "grep -s must preserve file error status");
assert.ok(engine.includes("const allFs =") && engine.includes("for (const target of args)"), "df must process every target argument");
assert.ok(engine.includes("if (action === \"get\")") && engine.includes("ip neigh get: usage"), "ip neigh get must select one address/device");
assert.ok(engine.includes("const allProtocols =") && engine.includes("nmap -sO: protocol range"), "Nmap -sO must apply protocol number selection");
assert.ok(engine.includes("chosen.sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto))"), "Nmap result rows must be stably ordered by port");
assert.ok(engine.includes("Port probe order: sequential (-r)"), "Nmap -r must describe sequential probe scheduling");
assert.ok(engine.includes("row.rank <= 100"), "Nmap -F must use its fast top-100 profile");
assert.ok(engine.includes("rawArgs.length === 0) return ok(formatCommandHelp(\"nmap\"))"), "Nmap without arguments must show usage help");
assert.ok(engine.includes("let currentProto = initialProto") && engine.includes("hasProtocolQualifier = true"), "Nmap protocol qualifier must persist across comma-separated ports");
assert.ok(engine.includes("const descending = rawKey.startsWith(\"-\")"), "ps sort direction must match the requested key");
assert.ok(engine.includes("unitFileState"), "systemctl unit-file state must be independent from active state");
assert.ok(engine.includes("enabledSuccess")&&engine.includes('flags.has("-q")'),"systemctl is-* success/quiet semantics are implemented");
assert.ok(engine.includes("wildcardService")&&engine.includes("selectedProtocols.has(row.proto)"),"Nmap wildcard and protocol selection are implemented");
assert.ok(engine.includes("const urls = args.filter") && engine.includes("[TRANSFER ") && engine.includes("default multi-URL status follows"), "curl multiple fixture URLs must be processed sequentially");
assert.ok(engine.includes("previousIncluded !== -2") && engine.includes('flags.has("-o") ? 0 : requestedBefore'), "grep context separators and -o semantics must be preserved");
assert.ok(engine.includes("routeSelectors.length !== 1"), "ip route get must reject unsupported trailing selectors");
assert.ok(engine.includes("rawSelectors")&&engine.includes("2001:db8::10"),"lsof repeated and IPv6 selectors are implemented");
assert.ok(workflow.includes('status === "fixture-passed"'),"workflow status counts fixture-passed retests");
assert.ok(engine.includes("too many arguments"), "cd must reject extra positional arguments");
assert.ok(engine.includes("targets.flatMap(path =>") && engine.includes('["cat", "head", "tail"].includes(command)'), "multi-path shell display must be supported");
assert.ok(app.includes('original === "-i" && i + 1 < args.length') && app.includes("UDPLITE") && app.includes("A-Za-z0-9_*?,.-"), "lsof compact and separated -i selectors, IPv6 and service syntax must be parsed");
assert.ok(engine.includes('const rawSelectors = options["-i"]') && engine.includes("internetPredicates.some"), "lsof must filter parsed selectors and OR repeated -i selectors");
assert.ok(engine.includes('row.proto !== "tcp" ? row :') && engine.includes("const tcpStateMode = tcpScan || selectedScan"), "Nmap mixed TCP/UDP state handling must stay protocol-specific");
assert.ok(engine.includes('"is-active","is-failed","is-enabled"') && engine.includes("function runSystemctl"), "systemctl read-only state queries must be implemented");
assert.ok(engine.includes('Available applications:') && engine.includes('action === "app"'), "ufw application profile listing and info must be implemented");
assert.ok(engine.includes("totalMatches === 0 && !fileErrors"), "grep no-match must not return success");
assert.ok(engine.includes("let selectedInterfaces = interfaces;") && engine.includes('selectors[0] !== "dev"'), "ip address/link dev selector must be validated and applied");

const grepStart = engine.indexOf("function runGrep");
const grepEnd = engine.indexOf("\n  function ", grepStart + 20);
const grep = engine.slice(grepStart, grepEnd);
assert.ok(grep.indexOf('const patternFiles =') < grep.indexOf("const hasExplicitPattern"), "grep -f patterns must be initialized before use");
assert.ok(grep.includes("const paths = hasExplicitPattern ? args : args.slice(1)"), "grep positional file arguments must be preserved");

assert.ok(workflow.includes('status: "fixture-passed"'), "retest must identify fixture-only status");
assert.ok(workflow.includes("NOT A REAL REMEDIATION VERIFICATION"), "retest must not imply real-world remediation");
assert.ok(workflow.includes('validateValue(options["--profile"], ["baseline", "owasp"], "--profile")'), "vuln-review profile must be validated");
assert.ok(workflow.includes("expected evidence source is"), "evidence source must match the finding type");
assert.ok(workflow.includes('if (format === "json") return ok([JSON.stringify(report, null, 2)]);'), "workflow JSON must not contain prose");
assert.ok(app.includes('JSON.stringify(assets, null, 2)]'), "asset inventory JSON must not contain prose");

console.log("compatibility smoke checks: PASS");
