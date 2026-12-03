const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function createLab() {
  const document = {
    getElementById() { return null; },
    querySelector() { return null; }
  };
  const sandbox = {
    console: { log() {}, info() {}, warn() {}, error() {} },
    document,
    window: { document: null }
  };
  const context = vm.createContext(sandbox);
  const appSource = fs.readFileSync("script.js", "utf8");
  const withoutInitialRender = appSource.replace(/\nrender\(\);\s*$/, "\n// Initial DOM rendering is intentionally skipped in the command harness.\n");
  assert.notEqual(withoutInitialRender, appSource, "test harness must intercept the final render() call");

  vm.runInContext(withoutInitialRender, context, { filename: "script.js" });
  vm.runInContext(fs.readFileSync("engine-v11.js", "utf8"), context, { filename: "engine-v11.js" });
  vm.runInContext(fs.readFileSync("workflow-v11.js", "utf8"), context, { filename: "workflow-v11.js" });
  return vm.runInContext(`({
    run: (command, white) => runSimulatedCommand(command, white),
    white: COMMANDS_WHITE,
    black: COMMANDS_BLACK,
    targetIp: LAB_IP,
    targetHost: LAB_HOST
  })`, context);
}

function output(result) {
  assert.ok(result && Array.isArray(result.lines), "command must return a lines array");
  assert.equal(typeof result.error, "boolean", "command must return an error flag");
  return Array.from(result.lines, String).join("\\n");
}

const lab = createLab();
assert.equal(lab.targetIp, "192.0.2.10", "one fixed documentation-only IP must be used by the lab");
assert.ok(!fs.readFileSync("script.js", "utf8").includes("192.168.0."), "random LAN-style target IPs must not be generated");

const uniqueMenuCommands = new Set([...lab.white, ...lab.black].map(item => item.name));
assert.equal(uniqueMenuCommands.size, 76, "menu count documented in README must match the source catalog");

let executed = 0;
for (const [pathName, commands, isWhite] of [
  ["whitehat", lab.white, true],
  ["blackhat", lab.black, false]
]) {
  for (const item of commands) {
    const result = lab.run(item.example, isWhite);
    const text = output(result);
    assert.ok(!text.includes("명령을 찾을 수 없습니다:"), `${pathName} menu command '${item.name}' is not routed to an implementation`);
    executed++;
  }
}
console.log(`menu command examples: PASS (${executed} examples across both paths)`);

for (const [name, command] of [
  ["Nmap", "nmap -sV training-target.local"],
  ["ping", "ping -c 4 training-target.local"],
  ["traceroute", "traceroute training-target.local"],
  ["dig", "dig +short training-target.local A"],
  ["host", "host training-target.local"]
]) {
  const text = output(lab.run(command, true));
  assert.ok(text.includes(lab.targetIp), `${name} must use the shared training target address`);
}
console.log("shared target address: PASS");

const ipJson = output(lab.run("ip -j -p addr show", true));
assert.doesNotThrow(() => JSON.parse(ipJson), "ip JSON mode must return valid JSON only");

const digShort = output(lab.run("dig +short training-target.local A", true)).trim();
assert.equal(digShort, lab.targetIp, "dig +short must contain only the answer");

const journalCat = output(lab.run("journalctl -o cat -n 2", true));
assert.ok(!journalCat.includes("[SIMULATION]"), "journalctl cat output must not append explanation text");

const silentCurl = lab.run("curl -s https://training-target.local/unavailable", true);
assert.equal(silentCurl.error, true, "curl -s must preserve transport failure status");

const silentGrep = lab.run("grep -s Failed /does/not/exist", true);
assert.equal(silentGrep.error, true, "grep -s must preserve file error status");

const invalidNetstat = lab.run("netstat state established", true);
assert.equal(invalidNetstat.error, true, "netstat must reject unsupported positional filters");

const multiCd = lab.run("cd /var/log /etc", true);
assert.equal(multiCd.error, true, "cd must reject multiple directory arguments");

console.log("output and error semantics: PASS");
console.log("runtime regression checks: PASS");
