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
assert.ok(engine.includes("const stateMap = { established:"), "ss state filter must be implemented");
assert.ok(engine.includes('statusUnavailable) return fail([])'), "curl -s must preserve failure status");
assert.ok(engine.includes("if (flags.has(\"+short\")) return ok(answers)"), "dig +short must contain answer data only");
assert.ok(engine.includes("const allFs =") && engine.includes("for (const target of args)"), "df must process every target argument");

const grepStart = engine.indexOf("function runGrep");
const grepEnd = engine.indexOf("\n  function ", grepStart + 20);
const grep = engine.slice(grepStart, grepEnd);
assert.ok(grep.indexOf('const patternFiles =') < grep.indexOf("const hasExplicitPattern"), "grep -f patterns must be initialized before use");
assert.ok(grep.includes("const paths = hasExplicitPattern ? args : args.slice(1)"), "grep positional file arguments must be preserved");

assert.ok(workflow.includes('status: "fixture-passed"'), "retest must identify fixture-only status");
assert.ok(workflow.includes("NOT A REAL REMEDIATION VERIFICATION"), "retest must not imply real-world remediation");
assert.ok(workflow.includes('if (format === "json") return ok([JSON.stringify(report, null, 2)]);'), "workflow JSON must not contain prose");
assert.ok(app.includes('JSON.stringify(assets, null, 2)]'), "asset inventory JSON must not contain prose");

console.log("compatibility smoke checks: PASS");
