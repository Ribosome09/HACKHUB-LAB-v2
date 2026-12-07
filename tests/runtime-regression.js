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
    URL,
    window: { document: null, URL }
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
    targetHost: LAB_HOST,
    assessmentParts: () => state.assessmentParts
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
const nmapWildcard=output(lab.run("nmap -p http* training-target.local",true));
assert.ok(nmapWildcard.includes("80/tcp")&&nmapWildcard.includes("8080/tcp"),"Nmap service wildcard must match fixture services");
const nmapRange=output(lab.run("nmap -p -1024 training-target.local",true));
assert.ok(nmapRange.includes("22/tcp")&&nmapRange.includes("443/tcp")&&!nmapRange.includes("3306/tcp"),"Nmap omitted range start defaults to 1");
assert.equal(lab.run("nmap -p 0 training-target.local",true).error,false,"Nmap accepts explicit port zero");
const nmapExclude=output(lab.run("nmap -sS -sU -p T:22,80,U:53,111 --exclude-ports U:53 training-target.local",true));
assert.ok(nmapExclude.includes("22/tcp")&&nmapExclude.includes("80/tcp")&&!nmapExclude.includes("53/udp"),"Nmap exclusion protocol qualifier persists");
const nmapUdp=output(lab.run("nmap -sU -p T:22 training-target.local",true));
assert.ok(!nmapUdp.includes("22/tcp"),"UDP-only Nmap scans must not show TCP rows");
const nmapProtocolExclude=output(lab.run("nmap -sO -p 1,6,17,47 --exclude-ports 6 training-target.local",true));
assert.ok(nmapProtocolExclude.includes("icmp")&&!nmapProtocolExclude.includes("tcp")&&nmapProtocolExclude.includes("udp"),"Nmap -sO honors excluded protocol numbers");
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
const curlBody=output(lab.run("curl -d q=training -d mode=sample https://training-target.local/",true));
assert.ok(curlBody.includes("Request body configured for POST: q=training&mode=sample"),"curl -d accepts repeated data fields and models their joined request body");
const curlGetData=output(lab.run("curl -G -d q=training https://training-target.local/",true));
assert.ok(curlGetData.includes("GET query mode: data would be appended to the query string (q=training)"),"curl -G moves data metadata to the query string");
const curlMultiple=lab.run("curl -s -S https://training-target.local/unavailable https://training-target.local/",true);
assert.equal(curlMultiple.error,false,"curl multiple-URL default status follows the final successful transfer");
assert.ok(output(curlMultiple).includes("[TRANSFER 1]")&&output(curlMultiple).includes("[TRANSFER 2]"),"curl multiple URLs are processed sequentially as separate fixture transfers");
const curlMultipleLastFails=lab.run("curl -s -S https://training-target.local/ https://training-target.local/unavailable",true);
assert.equal(curlMultipleLastFails.error,true,"curl multiple-URL status is failure when the final transfer fails");
assert.ok(lab.run("curl -s https://training-target.local/ extra",true).error,"curl rejects unsupported non-URL positional operands");

const silentGrep = lab.run("grep -s Failed /does/not/exist", true);
assert.equal(silentGrep.error, true, "grep -s must preserve file error status");

const invalidNetstat = lab.run("netstat state established", true);
assert.equal(invalidNetstat.error, true, "netstat must reject unsupported positional filters");

const multiCd = lab.run("cd /var/log /etc", true);
assert.equal(multiCd.error, true, "cd must reject multiple directory arguments");

console.log("output and error semantics: PASS");

console.log("tool-specific compatibility edge cases:");
const mixedNmap=output(lab.run("nmap -sA -sU -p T:22,U:53 training-target.local",true));
assert.ok(mixedNmap.includes("22/tcp unfiltered"),"Nmap ACK semantics must apply to TCP in a combined TCP+UDP scan");
assert.ok(mixedNmap.includes("53/udp open|filtered"),"Nmap UDP rows must retain UDP fixture states in a combined scan");
const lsofTcp443=output(lab.run("lsof -nP -iTCP:443",true));
assert.ok(lsofTcp443.includes("nginx")&&lsofTcp443.includes("443"),"lsof -iTCP:443 must return matching TCP/443 fixture rows");
assert.ok(!lsofTcp443.includes("*:80")&&!lsofTcp443.includes("*:22"),"lsof -iTCP:443 must exclude other ports");
const lsofV6=output(lab.run("lsof -nP -i6@[2001:db8::10]:8443",true));
assert.ok(lsofV6.includes("app-server-v6")&&lsofV6.includes("[2001:db8::10]:8443"),"lsof parses bracketed IPv6 selectors");
const lsofService=output(lab.run("lsof -nP -iTCP:https",true));
assert.ok(lsofService.includes("*:443")&&!lsofService.includes("*:80"),"lsof resolves service-name selectors");
const lsofMulti=output(lab.run("lsof -nP -iTCP:443 -iUDP:53",true));
assert.ok(lsofMulti.includes("*:443")&&lsofMulti.includes("127.0.0.1:53"),"multiple -i selectors are ORed");
assert.equal(output(lab.run("systemctl is-active nginx",true)).trim(),"active","systemctl is-active must resolve default .service suffix");
assert.equal(output(lab.run("systemctl is-failed legacy-sync",true)).trim(),"failed","systemctl is-failed must report failed unit");
assert.equal(output(lab.run("systemctl is-enabled app.socket",true)).trim(),"static","systemctl is-enabled must report unit-file state");
assert.equal(lab.run("systemctl is-active logrotate.timer",true).error,true,"is-active fails if no requested unit is active");
assert.equal(lab.run("systemctl is-failed nginx",true).error,true,"is-failed fails if no requested unit is failed");
assert.equal(lab.run("systemctl is-failed legacy-sync nginx",true).error,false,"is-failed succeeds if any requested unit is failed");
assert.equal(lab.run("systemctl is-active nginx missing.service",true).error,false,"is-active succeeds if any requested unit is active");
assert.equal(lab.run("systemctl --quiet is-active nginx",true).lines.length,0,"systemctl --quiet suppresses state output");
assert.equal(lab.run("systemctl --quiet is-active logrotate.timer",true).error,true,"quiet mode preserves failure status");
const ufwApps=output(lab.run("ufw app list",true));
assert.ok(ufwApps.includes("OpenSSH")&&ufwApps.includes("Nginx Full"),"ufw app list must enumerate profiles");
assert.ok(lab.run("ufw app info Unknown",true).error,"ufw app info must reject unknown profiles");
const iptablesNat=output(lab.run("iptables -t nat -S",true)),iptablesFilter=output(lab.run("iptables -S",true));
assert.ok(iptablesNat.includes("DNAT")&&iptablesNat.includes("PREROUTING")&&!iptablesNat.includes("-A INPUT ACCEPT tcp"),"iptables nat table must use nat-specific chains and rules");
assert.ok(iptablesFilter.includes("dpt:443")&&!iptablesFilter.includes("DNAT"),"iptables filter table must use its own rules");
assert.ok(lab.run("iptables",true).error,"iptables without -L or -S must return usage/error");
assert.ok(lab.run("iptables -t invalid -L",true).error,"iptables must reject unknown table");
assert.ok(lab.run("grep NOT_PRESENT /var/log/auth.log",true).error,"grep no-match must return non-zero result");
const grepCountNoMatch=lab.run("grep -c NOT_PRESENT /var/log/auth.log",true);
assert.ok(grepCountNoMatch.error&&output(grepCountNoMatch).trim().startsWith("0"),"grep -c no-match must print zero and return status 1");
const grepQuietWithMatchAndMissingFile=lab.run("grep -q -s Failed /var/log/auth.log /missing",true);
assert.equal(grepQuietWithMatchAndMissingFile.error,false,"grep -q must return success when a match is found");
const grepExplicitPattern=output(lab.run("grep -e Failed /var/log/auth.log",true));
assert.ok(grepExplicitPattern.includes("Failed password"),"grep -e uses an explicit pattern and treats remaining operands as files");
const grepPatternFile=output(lab.run("grep -f /home/analyst/patterns.txt /var/log/auth.log",true));
assert.ok(grepPatternFile.includes("Failed password"),"grep -f loads patterns from a virtual pattern file");
const grepContextFirst=output(lab.run("grep -C 0 mismatch /var/log/syslog",true));
assert.ok(!grepContextFirst.startsWith("--"),"grep context output must not begin with a group separator");
const grepContextGroups=output(lab.run("grep -C 0 -e 09:14:03 -e 09:19:01 /var/log/syslog",true));
assert.ok(grepContextGroups.includes("\n--\n"),"grep inserts a separator only between disjoint context groups");
const grepOnlyMatching=output(lab.run("grep -o -A 1 Failed /var/log/auth.log",true));
assert.ok(grepOnlyMatching.includes("Failed")&&!grepOnlyMatching.includes("Accepted publickey")&&!grepOnlyMatching.includes("\n--\n"),"grep -o ignores context lines and returns matching substrings only");
assert.ok(lab.run("ip addr get 192.0.2.25",true).error,"ip address object must reject unsupported get action");
assert.ok(lab.run("ip neigh get 192.0.2.1 dev eth0 extra",true).error,"ip neigh get rejects trailing arguments");
assert.ok(lab.run("ip route get 192.0.2.10 extra",true).error,"ip route get rejects unsupported trailing selectors");
const routeGet=output(lab.run("ip route get 192.0.2.10",true));
assert.ok(routeGet.includes("192.0.2.10 via 192.0.2.1"),"ip route get resolves one allowed fixture destination");
const lsSingle=output(lab.run("ls /var/log",true));
assert.ok(!lsSingle.startsWith("/var/log:"),"ls with one directory operand must show contents without a directory heading");
const lsMultiple=output(lab.run("ls /var/log /home/analyst",true));
assert.ok(lsMultiple.includes("/var/log:")&&lsMultiple.includes("/home/analyst:"),"ls with multiple directory operands prints per-directory headings");
const lsRecursive=output(lab.run("ls -R /var/log",true));
assert.ok(lsRecursive.startsWith("/var/log:"),"ls -R retains directory headings");
const ipDev=output(lab.run("ip addr show dev eth0",true));
assert.ok(ipDev.includes("eth0")&&!ipDev.includes("wlan0")&&!ipDev.includes("lo:"),"ip addr show dev IFACE must filter requested interface");
const ssDport=output(lab.run("ss -tna dport = :443",true));
assert.ok(ssDport.includes("192.0.2.10:443")&&!ssDport.includes("0.0.0.0:443"),"ss dport filter selects the matching peer socket");
const ssSport=output(lab.run("ss -tln sport = :443",true));
assert.ok(ssSport.includes("0.0.0.0:443")&&!ssSport.includes("0.0.0.0:80"),"ss sport filter selects the matching local listening port");
const ssAnd=output(lab.run("ss -tna state established dport = :443",true));
assert.ok(ssAnd.includes("ESTAB")&&ssAnd.includes("192.0.2.10:443")&&!ssAnd.includes("0.0.0.0:22"),"ss adjacent state and port filters combine with AND");
const ssOr=output(lab.run("ss -tna dport = :443 or sport = :22",true));
assert.ok(ssOr.includes("192.0.2.10:443")&&ssOr.includes("0.0.0.0:22"),"ss OR filter returns either matching socket group");
const ssAddress=output(lab.run("ss -tna src = 192.0.2.25 dst = 192.0.2.10",true));
assert.ok(ssAddress.includes("192.0.2.25:52144")&&ssAddress.includes("192.0.2.10:443"),"ss src/dst filters match local and peer fixture addresses");
assert.ok(lab.run("ss -tna dport = :70000",true).error,"ss rejects out-of-range port selectors");
assert.ok(lab.run("ss -tna state established or",true).error,"ss rejects incomplete boolean filter expressions");

lab.assessmentParts().retests.set("WEB-001",{status:"fixture-passed"});
const workflowStatus=output(lab.run("assessment-status",true));
assert.ok(/remediation \/ retest\s+0 \/ 1/.test(workflowStatus),"assessment-status counts fixture-passed retests");
console.log("runtime regression checks: PASS");
