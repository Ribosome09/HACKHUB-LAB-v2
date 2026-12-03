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
    optionCatalog: OPTION_CATALOG,
    tokenize: raw => tokenize(raw),
    parse: (command, args) => parseCommandOptions(command, args),
    targetIp: LAB_IP,
    targetHost: LAB_HOST
  })`, context);
}

function output(result) {
  assert.ok(result && Array.isArray(result.lines), "command must return a lines array");
  assert.equal(typeof result.error, "boolean", "command must return an error flag");
  return Array.from(result.lines, String).join("\n");
}

const lab = createLab();
assert.equal(lab.targetIp, "192.0.2.10", "one fixed documentation-only IP must be used by the lab");
assert.ok(!fs.readFileSync("script.js", "utf8").includes("192.168.0."), "random LAN-style target IPs must not be generated");

const allMenuItems = [...lab.white, ...lab.black];
const uniqueMenuCommands = new Set(allMenuItems.map(item => item.name));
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

// Verify that Nmap option combinations change the selected data, not just the help text.
const nmapDefault = output(lab.run("nmap -sV training-target.local", true));
const nmapOnly80 = output(lab.run("nmap -sV -p 80 training-target.local", true));
const nmapPorts = output(lab.run("nmap -sV -p 22,80,443 training-target.local", true));
const nmap80WithoutVersion = output(lab.run("nmap -p 80 training-target.local", true));
const nmapFast = output(lab.run("nmap -F training-target.local", true));
const nmapHelp = lab.run("nmap", false);
const nmapLight = output(lab.run("nmap -sV --version-light training-target.local", true));
const nmapAll = output(lab.run("nmap -sV --version-all training-target.local", true));
const nmapSequential = output(lab.run("nmap -sV -r training-target.local", true));
assert.equal(nmapHelp.error, false, "nmap without arguments must show usage help instead of requiring a target");
assert.ok(nmapHelp.lines.some(line => String(line).includes("Usage: nmap")), "nmap without arguments must show the usage synopsis");
assert.ok(nmapDefault.includes("22/tcp") && nmapDefault.includes("443/tcp"), "Nmap -sV without -p must use the default TCP fixture selection");
assert.ok(nmapDefault.includes("OpenSSH 9.2") && nmapDefault.includes("nginx 1.24"), "Nmap -sV must show versions for open fixture services");
assert.ok(nmapOnly80.includes("80/tcp") && !nmapOnly80.includes("22/tcp") && !nmapOnly80.includes("443/tcp"), "Nmap -sV -p 80 must show only the explicitly selected port");
assert.ok(nmapOnly80.includes("nginx 1.24"), "Nmap -sV -p 80 must retain version detection for the selected open service");
assert.ok(nmapPorts.includes("22/tcp") && nmapPorts.includes("80/tcp") && nmapPorts.includes("443/tcp"), "Nmap -p 22,80,443 must select each requested port");
assert.ok(!nmapPorts.includes("3306/tcp") && !nmapPorts.includes("8080/tcp"), "Nmap explicit -p must exclude unrequested fixture ports");
assert.ok(!nmap80WithoutVersion.includes("VERSION") && !nmap80WithoutVersion.includes("nginx 1.24"), "Nmap -p 80 without -sV must not display a service version");
assert.ok(nmapFast.includes("25/tcp") && nmapFast.includes("8080/tcp"), "Nmap -F must use the fast top-100 profile, not only the first three fixture rows");
assert.ok(nmapLight.includes("Version probe intensity: 2/9"), "--version-light must select intensity 2");
assert.ok(nmapAll.includes("Version probe intensity: 9/9"), "--version-all must select intensity 9");
assert.ok(nmapSequential.includes("Port probe order: sequential (-r)"), "-r must describe sequential probe order without changing sorted result rows");
assert.ok(nmapDefault.indexOf("25/tcp") < nmapDefault.indexOf("3306/tcp"), "Nmap output rows must remain numerically ordered by port");
console.log("Nmap option-dependent results: PASS (-sV, -p filtering, -F, -r, version profiles, no-argument help)");

// Execute every option definition independently using a valid positional example for its command.
// This catches declared options that are not wired to an executable command path or crash the engine.
const exampleByCommand = new Map();
for (const item of allMenuItems) if (!exampleByCommand.has(item.name)) exampleByCommand.set(item.name, item);
let optionCases = 0;
const optionFailures = [];
for (const [command, definitions] of Object.entries(lab.optionCatalog)) {
  const menuItem = exampleByCommand.get(command);
  assert.ok(menuItem, `option catalog command '${command}' must exist in one learning path`);
  const isWhite = lab.white.some(item => item.name === command);
  const baseTokens = lab.tokenize(menuItem.example).slice(1);
  const baseParsed = lab.parse(command, baseTokens);
  assert.equal(baseParsed.errors.length, 0, `base example for '${command}' must parse before option matrix`);
  let positionals = [...baseParsed.positionals];

  for (const definition of definitions) {
    const flag = definition.flags[0];
    // grep -e/-f supply their own pattern source; keep only the file operand(s).
    if (command === "grep" && ["-e", "-f"].includes(flag)) positionals = [...baseParsed.positionals].slice(1);
    else positionals = [...baseParsed.positionals];
    const parts = [command, flag];
    if (definition.value && !definition.optionalValue) {
      const sample = definition.values?.[0] ?? "1";
      parts.push(String(sample));
    }
    if (command === "date" && flag === "-d" && !definition.value) parts.push("yesterday");
    parts.push(...positionals);
    const input = parts.join(" ");
    try {
      const parsed = lab.parse(command, parts.slice(1));
      assert.equal(parsed.errors.length, 0, `${command} ${flag} should parse as a declared option: ${parsed.errors.join("; ")}`);
      const result = lab.run(input, isWhite);
      const text = output(result);
      assert.ok(!text.includes("명령을 찾을 수 없습니다:"), `${command} ${flag} did not reach a command handler`);
    } catch (error) {
      optionFailures.push(`${command} ${flag}: ${error.message}`);
    }
    optionCases++;
  }
}
assert.deepEqual(optionFailures, [], `declared option execution failures:\n${optionFailures.join("\n")}`);
console.log(`declared option matrix: PASS (${optionCases} individual option cases)`);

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
