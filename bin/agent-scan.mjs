#!/usr/bin/env node
// agent-scan — offline static security scanner for AI-agent-facing files.
// Same deterministic rules as the heartwood-agentscan Worker; nothing is
// uploaded, nothing is executed.
import { readFileSync } from "node:fs";
import { runScan, scoreFor, fetchContent, CLI_VERSION, VERSION } from "../lib.js";

const USAGE = `agent-scan — static security scan for agent skills & scripts

Usage:
  agent-scan <file>            scan a local file (SKILL.md, script, package.json, config)
  agent-scan --url <https-url> fetch a public https URL and scan it
  agent-scan --stdin           scan pasted stdin
  agent-scan --human <file>    human-readable summary instead of JSON

Options:
  --name <name>                override the filename used for rule selection
  --json                       force JSON output (default when not --human)
  --version                    print the CLI version and exit

Verdicts: CLEAN | REVIEW | SUSPICIOUS | MALICIOUS (pattern-level; SUSPICIOUS
means a human should read it, CLEAN is not a guarantee).
Exit code: 0 = CLEAN, 1 = REVIEW, 2 = SUSPICIOUS or MALICIOUS, 3 = usage/error.
`;

function exitFor(v) {
  if (v === "CLEAN") return 0;
  if (v === "REVIEW") return 1;
  return 2;
}

const args = process.argv.slice(2);
if (args.length === 0) {
  console.log(USAGE);
  process.exit(3);
}
if (args.includes("--help") || args.includes("-h")) {
  console.log(USAGE);
  process.exit(0);
}

if (args.includes("--version") || args.includes("-v")) {
  console.log(`agent-scan-cli ${CLI_VERSION} (engine: heartwood-agentscan ${VERSION})`);
  process.exit(0);
}

let human = false, name = "", content = null, sourceUrl = null;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === "--human") human = true;
  else if (a === "--json") human = false;
  else if (a === "--stdin") content = readFileSync(0, "utf8");
  else if (a === "--name") name = args[++i] || "";
  else if (a === "--url") {
    sourceUrl = args[++i];
    if (!sourceUrl) { console.error("error: --url requires an https URL"); process.exit(3); }
  } else if (a.startsWith("--")) { console.error("error: unknown flag " + a); process.exit(3); }
  else if (!sourceUrl) sourceUrl = null;
  else { console.error("error: unexpected argument " + a); process.exit(3); }
}

async function main() {
  if (!content && sourceUrl) {
    let target;
    try { target = new URL(sourceUrl); } catch { console.error("error: invalid URL"); process.exit(3); }
    if (!["http:", "https:"].includes(target.protocol)) { console.error("error: URL must be http(s)"); process.exit(3); }
    const f = await fetchContent(sourceUrl, `agent-scan-cli/${CLI_VERSION}`);
    content = f.content;
    if (!name) name = f.name;
  }
  if (content == null) {
    const file = args.find((a, i) => !a.startsWith("--") && !(args[i - 1] === "--name"));
    if (!file) { console.error("error: provide a file, --url, or --stdin"); process.exit(3); }
    // v1.1.1 (C-0854): a missing/unreadable local file used to die as a raw
    // ENOENT stack line; name the file and the cause instead.
    try {
      content = readFileSync(file, "utf8");
    } catch (e) {
      const code = e && e.code;
      if (code === "ENOENT") console.error(`error: file not found: ${file}`);
      else if (code === "EACCES" || code === "EPERM") console.error(`error: cannot read file (permission denied): ${file}`);
      else if (code === "EISDIR") console.error(`error: not a regular file: ${file} (pass a file path, a --url, or --stdin)`);
      else console.error(`error: cannot read file ${file}: ${String((e && e.message) || e)}`);
      process.exit(3);
    }
    if (!name) name = file;
  }
  if (!content || !content.trim()) { console.error("error: empty input"); process.exit(3); }

  const result = runScan(name, content);

  if (human) {
    const score = scoreFor(result.verdict);
    console.log(`agent-scan: ${result.verdict} (score ${score}) — ${name || "pasted"}`);
    if (result.reasoning) console.log(result.reasoning);
    for (const f of result.findings) {
      console.log(`  [${f.severity}] ${f.rule}: ${f.why}`);
    }
    if (!result.findings.length) console.log("  no known signals found (pattern-level only; not a guarantee)");
  } else {
    console.log(JSON.stringify({
      verdict: result.verdict,
      score: scoreFor(result.verdict),
      source: sourceUrl || name || "pasted",
      findings: result.findings,
      reasoning: result.reasoning,
      scanner: `agent-scan-cli/${CLI_VERSION} (engine: heartwood-agentscan ${VERSION})`,
      checked_at: new Date().toISOString(),
    }, null, 2));
  }
  process.exit(exitFor(result.verdict));
}

main().catch((e) => { console.error("error:", String(e && e.message || e)); process.exit(3); });