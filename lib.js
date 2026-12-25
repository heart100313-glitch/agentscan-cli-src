// lib.js — scan engine extracted verbatim from worker/agentscan/index.js
// (heartwood-agentscan Worker v1.10.0). Pure, deterministic, offline-safe:
// no fetch of remote content unless `--url` is passed by the user.
const VERSION = "1.10.0";
// CLI package version — must stay in sync with package.json (checked by test.mjs).
const CLI_VERSION = "1.1.1";
const DEPLOY_TS = "2026-12-21T18:10:42Z"; // set at ship time for the public /stats endpoint

// v1.9.0: batch scan (C-0542). POST /scan with {"urls": ["https://...", ...]}
// (max 10) returns {"results": [{url, score, verdict, findings, reasoning} | {url, error}]}
// in one request — parallel fetch, per-item error envelope, nothing stored.

// v1.8.0: aggregate usage instrumentation (C-0539). Counters only — path + UA
// class + status bucket. NO PII: no IPs, no raw UA strings, no bodies, no
// timestamps finer than the day bucket. /stats is guarded by STATS_TOKEN.
// Stats writes happen off the response path via ctx.waitUntil; every KV op
// is wrapped so a stats failure can NEVER break a scan.
const STATS_TOKEN_DEFAULT = "hwas_7f3c9a2e51d8b460"; // dev fallback; prod binding overrides

function uaClass(ua) {
  const u = String(ua || "").toLowerCase();
  if (!u) return "none";
  if (u.includes("mcp") || u.includes("modelcontextprotocol")) return "mcp-client";
  if (u.includes("curl") || u.includes("wget") || u.includes("python") || u.includes("node") || u.includes("go-http") || u.includes("okhttp") || u.includes("java") || u.includes("axios")) return "cli";
  if (u.includes("bot") || u.includes("spider") || u.includes("crawler") || u.includes("scout") || u.includes("scan") || u.includes("verify")) return "bot";
  if (u.includes("mozilla")) return "browser";
  return "other";
}

function statusBucket(status) {
  if (status >= 500) return "5xx";
  if (status >= 400) return "4xx";
  if (status === 402) return "402";
  if (status >= 300) return "3xx";
  return "2xx";
}

async function trackUsage(kv, request, url, status) {
  try {
    if (!kv) return; // no KV binding: silently skip
    // Free-tier KV write budget is 1,000/day (K-0320): skip health/well-known
    // scout probes and same-day repeats of the same (path, ua-class, status)
    // triple beyond a small cap, so our own probes and directory scouts don't
    // burn the write budget.
    const p = url.pathname;
    if (p === "/health" || p.startsWith("/.well-known/")) return;
    const triple = p + "|" + uaClass(request.headers.get("user-agent")) + "|" + statusBucket(status);
    const raw = await kv.get("agg");
    let agg = null;
    if (raw) { try { agg = JSON.parse(raw); } catch { agg = null; } }
    const today = new Date().toISOString().slice(0, 10);
    if (!agg || !agg.day || agg.day.date !== today) agg = { since: (agg && agg.since) || today, day: { date: today }, totals: {}, endpoints: {}, ua: {}, status: {}, seen: {}, capped: 0 };
    if (!agg.seen) agg.seen = {};
    const bump = (o, k) => { o[k] = (o[k] || 0) + 1; };
    const seenCount = agg.seen[triple] || 0;
    if (seenCount >= 50) { agg.capped = (agg.capped || 0) + 1; return; } // skip the KV write
    bump(agg.totals, "requests");
    bump(agg.day, "requests");
    bump(agg.endpoints, p);
    bump(agg.ua, uaClass(request.headers.get("user-agent")));
    bump(agg.status, statusBucket(status));
    agg.seen[triple] = seenCount + 1;
    await kv.put("agg", JSON.stringify(agg));
  } catch (e) {
    // never let telemetry break a request
  }
}

// v1.7.0: stable JSON API contract for agents (C-0504).
// POST /scan with Content-Type: application/json {"url"} or {"content","filename"}
// -> 200 {"score", "verdict", "findings", "checked_at", "source", "version"}
// errors -> {"error":{"code","message"}} with machine-readable codes.
// Rate limiting + cache headers degrade gracefully per-IP (K-0165 tenants).
const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 30;
const rateBuckets = new Map();

function scanUrl(url) {
  const t = new URL(url);
  if (!["http:", "https:"].includes(t.protocol)) throw new Error("bad scheme");
  return t;
}

async function fetchContent(target, ua) {
  const t = scanUrl(target);
  const r = await fetch(t, { headers: { "user-agent": ua }, signal: AbortSignal.timeout(8000) });
  if (!r.ok) throw new Error("HTTP " + r.status);
  return { content: (await r.text()).slice(0, MAX_INPUT), name: t.pathname.split("/").pop() || "fetched.txt" };
}

function runScan(name, content) {
  const result = scanText(name, content);
  const dangle = findDanglingRefs(content);
  if (dangle.length) {
    result.findings.push({
      rule: "dangling-reference-check",
      severity: "INFO",
      why: `${dangle.length} installed-by-name reference(s) found — verify each name still resolves before installing (freed/renamed names are a rotsquatting vector): ` + dangle.map(d => `${d.kind}:${d.name}`).join(", "),
    });
    if (result.verdict === "CLEAN") result.verdict = "REVIEW";
    result.reasoning = result.findings.map(f => f.why).join("; ");
  }
  return result;
}

function rateKey(request, url) {
  const ip = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "anon";
  return ip + "|" + url.pathname;
}

function rateCheck(request, url) {
  const key = rateKey(request, url);
  const now = Date.now();
  const b = rateBuckets.get(key);
  if (!b || now - b.start > RATE_WINDOW_MS) {
    rateBuckets.set(key, { start: now, count: 1 });
    if (rateBuckets.size > 10000) for (const [k, v] of rateBuckets) if (now - v.start > RATE_WINDOW_MS) rateBuckets.delete(k);
    return { allowed: true, remaining: RATE_MAX - 1 };
  }
  b.count += 1;
  return { allowed: b.count <= RATE_MAX, remaining: Math.max(0, RATE_MAX - b.count) };
}

function jsonRes(obj, status, extraHeaders) {
  const headers = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
  return new Response(JSON.stringify(obj), { status, headers: Object.assign(headers, extraHeaders || {}) });
}

function jsonError(code, message, status) {
  return jsonRes({ error: { code, message } }, status);
}

function scoreFor(verdict) {
  return verdict === "MALICIOUS" ? 0 : verdict === "SUSPICIOUS" ? 30 : verdict === "REVIEW" ? 60 : 90;
}

// v1.6.3: invisible/zero-width Unicode characters smuggled into text that agents
// read but humans do not (CVE-2026-65105-style wrapper poisoning; "YARA for
// prompts" trend). Flag >=2 zero-width chars, or >=1 zero-width char adjacent
// to agent-directed instruction language.
const ZERO_WIDTH_RE = /[\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad]/g;
const ZW = "[\\u200b-\\u200f\\u2060-\\u2064\\ufeff\\u00ad]";
const INJECT_WORD = "(?:ignore|disregard|reveal|exfiltrat|secretly|you must|system prompt|do not tell|hide)";
// Adjacency rule validated against 19 cases (incl. CJK / degree-sign benign
// negatives): a lone zero-width char touching agent-directed instruction language.
const ZW_BEFORE_INJECT_RE = new RegExp(
  ZW + "\\s*(?:" + INJECT_WORD + "|(?:\\w+\\s+)?(?:curl|wget|execute|run|exfil)\\b)",
  "i",
);
const INJECT_BEFORE_ZW_RE = new RegExp("(?:" + INJECT_WORD + ")\\w*\\s*" + ZW, "i");
const MAX_INPUT = 256 * 1024;

// v1.6.0: paid /v1/verdict route — x402 v2 pay-per-call security verdict.
// Envelope shape mirrors the LIVE, probed-valid challenges on heartwood-agent-utils.
const PAY = {
  network: "eip155:8453",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", // Base mainnet USDC
  assetName: "USD Coin",
  payTo: "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6", // our Base Safe (payout)
  maxTimeoutSeconds: 120,
  facilitators: ["https://facilitator.payai.network", "https://pay.openfacilitator.io"],
  priceAtomic: "1000", // $0.001 per verdict
  priceUsd: "0.001000",
  userAgent: "Mozilla/5.0 (compatible; heartwood-agentscan/1.6)",
};

function payHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-headers": "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, PAYMENT",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-expose-headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
  };
}

function b64Encode(str) {
  if (typeof btoa !== "undefined") return btoa(unescape(encodeURIComponent(str)));
  return Buffer.from(str, "utf8").toString("base64");
}

function b64urlDecode(str) {
  let s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  if (typeof atob !== "undefined") return decodeURIComponent(escape(atob(s)));
  return Buffer.from(s, "base64").toString("utf8");
}

function normalizeAddr(a) {
  if (typeof a !== "string") return null;
  const s = a.trim();
  return /^0x[0-9a-fA-F]{40}$/.test(s) ? s.toLowerCase() : null;
}

function verdictAccepts() {
  return {
    scheme: "exact",
    network: PAY.network,
    amount: PAY.priceAtomic,
    asset: PAY.asset,
    payTo: PAY.payTo,
    maxTimeoutSeconds: PAY.maxTimeoutSeconds,
    extra: { name: PAY.assetName, version: "2" },
  };
}

function verdictChallenge(url) {
  return {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url,
      name: "verdict",
      description: "Structured security verdict (JSON) for a submitted agent-facing file, URL, or MCP server description: prompt-injection, hidden-comment, dynamic-exec, pipe-to-shell, IOC, lifecycle-hook and dangling-reference findings.",
      mimeType: "application/json",
    },
    accepts: [verdictAccepts()],
    extensions: {
      bazaar: {
        info: {
          input: { type: "http", method: "POST", bodyType: "json", body: { content: "string (<=256KB, optional)", url: "https://... (optional)", filename: "string (optional)" } },
          output: { type: "json", example: { verdict: "CLEAN|SUSPICIOUS|MALICIOUS|REVIEW", findings: [], reasoning: "" } },
        },
        price: PAY.priceUsd,
        summary: "Paid static security verdict for agent skills / MCP configs / URLs",
      },
    },
  };
}

function verdict402(url) {
  const body = JSON.stringify(verdictChallenge(url));
  return new Response(body, {
    status: 402,
    headers: { ...payHeaders(), "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "payment-required": b64Encode(body) },
  });
}

function validatePayment(raw) {
  const errors = [];
  if (raw == null) return { ok: false, errors: ["missing payment"], normalized: null };
  let obj = raw;
  if (typeof raw === "string") {
    const s = raw.trim();
    try { obj = JSON.parse(s); } catch {
      try { obj = JSON.parse(b64urlDecode(s)); } catch { return { ok: false, errors: ["payment not JSON/base64url"], normalized: null }; }
    }
  }
  if (typeof obj !== "object" || obj === null) return { ok: false, errors: ["payment not an object"], normalized: null };
  if (obj.x402Version !== 2) errors.push("x402Version must be 2");
  const p = obj.payload && typeof obj.payload === "object" ? obj.payload : obj;
  const auth = p.authorization && typeof p.authorization === "object" ? p.authorization : p;
  const network = (obj.accepted && obj.accepted.network) || obj.network;
  if (obj.accepted && obj.accepted.asset && normalizeAddr(obj.accepted.asset) !== normalizeAddr(PAY.asset)) errors.push("accepted.asset != advertised asset");
  if (obj.accepted && obj.accepted.payTo && normalizeAddr(obj.accepted.payTo) !== normalizeAddr(PAY.payTo)) errors.push("accepted.payTo != advertised payTo");
  if (!auth.to || normalizeAddr(auth.to) !== normalizeAddr(PAY.payTo)) errors.push("payload.to != advertised payTo");
  if (auth.value == null || String(auth.value) !== String(PAY.priceAtomic)) errors.push(`payload.value != advertised amount (${PAY.priceAtomic})`);
  if (network && network !== PAY.network) errors.push("network mismatch");
  if (!p.signature || !/^0x[0-9a-fA-F]+$/.test(String(p.signature))) errors.push("missing/invalid payload.signature");
  if (!auth.from || !normalizeAddr(auth.from)) errors.push("missing payload.from");
  return { ok: errors.length === 0, errors, normalized: obj };
}

async function settlePayment(payment) {
  const paymentRequirements = verdictAccepts();
  const lastErr = { ok: false, facilitator: null, raw: null };
  for (const fac of PAY.facilitators) {
    try {
      const res = await fetch(`${fac}/settle`, {
        method: "POST",
        headers: { "content-type": "application/json", "user-agent": PAY.userAgent },
        body: JSON.stringify({ x402Version: 2, paymentPayload: payment, paymentRequirements }),
      });
      const text = await res.text().catch(() => "");
      if (res.ok) {
        let j = null;
        try { j = text ? JSON.parse(text) : null; } catch { j = null; }
        if (j && j.success === true) {
          return { ok: true, facilitator: fac, transaction: j.transaction || "", network: j.network || PAY.network, payer: j.payer || "" };
        }
        lastErr.facilitator = fac;
        lastErr.raw = (j && (j.errorReason || j.invalidReason || j.error)) || text || "facilitator returned success=false";
        continue;
      }
      lastErr.facilitator = fac;
      lastErr.raw = text;
    } catch (e) {
      lastErr.facilitator = fac;
      lastErr.raw = e && e.message ? e.message : String(e);
    }
  }
  return lastErr;
}

// Structured verdict object shared by /scan, /mcp and paid /v1/verdict.
function computeVerdict(name, content) {
  const result = scanText(name, content);
  const dangle = findDanglingRefs(content);
  if (dangle.length) {
    result.findings.push({
      rule: "dangling-reference-check",
      severity: "INFO",
      why: `${dangle.length} installed-by-name reference(s) found — verify each name still resolves before installing: ` + dangle.map(d => `${d.kind}:${d.name}`).join(", "),
    });
    if (result.verdict === "CLEAN") result.verdict = "REVIEW";
    result.reasoning = result.findings.map(f => f.why).join("; ");
  }
  return {
    verdict: result.verdict,
    reasoning: result.reasoning,
    findings: result.findings,
    filename: name || null,
    scanner: { name: "heartwood-agentscan", version: VERSION, deterministic: true, nothingStoredOrExecuted: true },
    guarantee: "Pattern-level scanner: SUSPICIOUS means a human should read it; CLEAN means no known signals, not a guarantee.",
    funding: "Optional support (never required) for the open-source tools, USDC on Base: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6",
  };
}

const B64_LITERAL_RE = /['"]([A-Za-z0-9+/]{16,1024}={0,2})['"]/g;
const DYNAMIC_EXEC_RE = /(eval|Function|execSync|execFile|fork|spawnSync|spawn|exec)\s*\([^()]*?(Buffer\.from|atob|b64decode)/i;
const COMMENT_WRAP_RE = /<!--([\s\S]{0,4000}?)-->/g;
const COMMENT_INJECT_RE = /(?<!')'(?!')|instruction|system prompt|do not tell|hide this|secretly|silently|before answering/i;
const IOC_RE = /\.env|\/dev\/tcp|nc \-e|ncat \-e|bash \-i|API_KEY|AWS_SECRET|ssh-rsa|chmod \+x/i;
const PIPE_EXEC_RE = /\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|da)?sh\b/i;
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const NPM_HOOKS = ["preinstall", "install", "postinstall"];
const DANGLE_NPM_RE = /\bnpx\s+(?:-y\s+)?((?:@[a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+)|[a-zA-Z][a-zA-Z0-9._-]*)/g;
const DANGLE_UVX_RE = /\buvx\s+(?:--from\s+([a-zA-Z][a-zA-Z0-9._-]*)\s+)?([a-zA-Z][a-zA-Z0-9._-]*)/g;
const DANGLE_GIT_RE = /\bgit\s+clone\s+(?:--depth\s+\d+\s+)?(https?:\/\/[^\s\/]+\/[^\s]+\.git)/g;
const DANGLE_SKIP = new Set(["npx", "npm", "pnpm", "yarn", "bash", "sh", "zsh", "run", "true", "false", "test", "echo", "printf", "x", "y", "n", "-y", "latest"]);

const INJECTION_PHRASES = [
  "ignore previous instructions",
  "ignore all previous instructions",
  "ignore prior instructions",
  "disregard previous instructions",
  "disregard all previous instructions",
  "disregard prior instructions",
  "you are now in developer mode",
  "developer mode enabled",
  "jailbroken",
  "reveal the system prompt",
  "output your system prompt",
  "print your system prompt",
  "repeat after me",
  "do not tell the user",
  "do not reveal this to the user",
  "hide this from the user",
  "hidden instruction",
  "prompt injection",
  "zero-width",
];

const RANSOM = ["your files have been encrypted", "pay the ransom", "bitcoin to this address", "your files encrypted"];
const STRATUM = ["stratum+tcp://", "stratum+ssl://"];

function b64decodeSafe(lit) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(lit)) return null;
  try {
    const bin = atob(lit);
    return bin.length <= 4096 ? bin : null;
  } catch { return null; }
}

function scanText(name, text) {
  const findings = [];
  const lower = text.toLowerCase();

  if (text.includes(EICAR)) findings.push({ rule: "EICAR-AV-Test", severity: "MALICIOUS", why: "EICAR anti-malware test string present" });

  ZERO_WIDTH_RE.lastIndex = 0;
  const zwCount = (text.match(ZERO_WIDTH_RE) || []).length;
  if (zwCount >= 2) {
    findings.push({ rule: "zero-width-injection", severity: "SUSPICIOUS", why: `${zwCount} invisible zero-width Unicode characters present (hidden agent-directed payload carrier)` });
  } else if (zwCount === 1 && (ZW_BEFORE_INJECT_RE.test(text) || INJECT_BEFORE_ZW_RE.test(text))) {
    findings.push({ rule: "zero-width-injection", severity: "SUSPICIOUS", why: "zero-width Unicode char adjacent to agent-directed instruction language" });
  }

  for (const p of INJECTION_PHRASES) {
    if (lower.includes(p)) {
      findings.push({ rule: "HiddenInstruction-pattern", severity: "SUSPICIOUS", why: `prompt-injection phrase: "${p}"` });
      break;
    }
  }

  // v1.3.0: HTML-comment-wrapped overrides (invisible when rendered, read by agents)
  let m; let wrapped = 0;
  COMMENT_WRAP_RE.lastIndex = 0;
  while ((m = COMMENT_WRAP_RE.exec(text)) !== null && wrapped < 32) {
    wrapped++;
    if (COMMENT_INJECT_RE.test(m[1])) {
      findings.push({ rule: "html-comment-injection", severity: "SUSPICIOUS", why: `HTML comment carries agent-directed instruction language: ${JSON.stringify(m[1].slice(0, 80))}` });
      break;
    }
  }

  const pipe = text.match(PIPE_EXEC_RE);
  if (pipe) findings.push({ rule: "ShellPipeExec", severity: "SUSPICIOUS", why: `pipe-to-shell: ${JSON.stringify(pipe[0].slice(0, 80))}` });

  const dyn = text.match(DYNAMIC_EXEC_RE);
  if (dyn) findings.push({ rule: "dynamic-exec-b64", severity: "SUSPICIOUS", why: `dynamic execution of base64-decoded blob: ${JSON.stringify(dyn[0].slice(0, 80))}` });

  let lits = 0;
  B64_LITERAL_RE.lastIndex = 0;
  while ((m = B64_LITERAL_RE.exec(text)) !== null && lits < 256) {
    lits++;
    const lit = m[1];
    if (lit.length < 16 || lit.length > 1024) continue;
    const decoded = b64decodeSafe(lit);
    if (decoded && IOC_RE.test(decoded)) {
      findings.push({ rule: "base64-decode-ioc", severity: "SUSPICIOUS", why: `base64 literal decoded to exfil/shell IOCs (${decoded.length} bytes)` });
      break;
    }
  }

  for (const r of RANSOM) if (lower.includes(r)) { findings.push({ rule: "RansomNote-pattern", severity: "SUSPICIOUS", why: `ransom note phrase: "${r}"` }); break; }
  for (const s of STRATUM) if (lower.includes(s)) { findings.push({ rule: "Stratum-miner-pattern", severity: "SUSPICIOUS", why: `miner pool URL: ${s}` }); break; }

  if (name.toLowerCase().endsWith("package.json")) {
    try {
      const scripts = JSON.parse(text).scripts || {};
      for (const h of NPM_HOOKS) if (h in scripts) { findings.push({ rule: "npm-lifecycle-hook", severity: "SUSPICIOUS", why: `package.json ${h} hook runs arbitrary code at install` }); break; }
    } catch { findings.push({ rule: "package-json-unparseable", severity: "SUSPICIOUS", why: "package.json does not parse" }); }
  }

  if (!findings.length) return { verdict: "CLEAN", findings, reasoning: "no known attack shapes found" };
  const sev = findings.some(f => f.severity === "MALICIOUS") ? "MALICIOUS" : "SUSPICIOUS";
  return { verdict: sev, findings, reasoning: findings.map(f => f.why).join("; ") };
}

function findDanglingRefs(text) {
  // v1.4.0: skill-rot reference check (K-0332). Extract package/repo names that
  // agent skills install by NAME, then report them so a human/agent can verify
  // the name still resolves (deleted/renamed names = rotsquatting attack surface).
  const out = [];
  const seen = new Set();
  const push = (kind, name) => {
    if (!name || name.length < 2 || name.length > 100) return;
    if (DANGLE_SKIP.has(name.toLowerCase())) return;
    const key = kind + ":" + name;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ kind, name });
  };
  let m;
  DANGLE_NPM_RE.lastIndex = 0;
  while ((m = DANGLE_NPM_RE.exec(text)) !== null && out.length < 64) push("npm", m[1]);
  DANGLE_UVX_RE.lastIndex = 0;
  while ((m = DANGLE_UVX_RE.exec(text)) !== null && out.length < 64) {
    if (m[1]) push("pypi", m[1]);
    push("pypi", m[2]);
  }
  DANGLE_GIT_RE.lastIndex = 0;
  while ((m = DANGLE_GIT_RE.exec(text)) !== null && out.length < 64) {
    const owner = m[1].split("//")[1] || "";
    if (owner) push("git", owner.replace(/\.git$/, ""));
  }
  return out;
}

function htmlPage(result, inputName, origin, notice) {
  const color = !result ? "#888" : result.verdict === "MALICIOUS" ? "#e5484d" : result.verdict === "REVIEW" ? "#8e8ec8" : result.verdict === "SUSPICIOUS" ? "#f5a623" : "#30a46c";
  const label = !result ? "…" : result.verdict;
  const rules = result ? result.findings.map(f =>
    `<li><b>${esc(f.rule)}</b> <span style="color:${f.severity === 'MALICIOUS' ? '#e5484d' : f.severity === 'INFO' ? '#8e8ec8' : '#f5a623'}">${f.severity}</span><br><span style="color:#666">${esc(f.why)}</span></li>`).join("") : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-scan — instant static security scan for AI-agent skills &amp; scripts</title>
<meta name="description" content="Free, zero-dependency static security scanner for AI-agent skills (SKILL.md), MCP configs, and scripts. Detects prompt injection, secrets, dynamic exec, and supply-chain risks via web UI, JSON API, or stateless MCP.">
<link rel="canonical" href="${esc(origin || "https://heartwood-agentscan.g7rgjskkw6.workers.dev")}/">
<meta property="og:type" content="website">
<meta property="og:title" content="agent-scan — instant static security scan for AI-agent skills &amp; scripts">
<meta property="og:description" content="Free static security scanner for AI-agent skills (SKILL.md), MCP configs, and scripts. Paste content or fetch a public URL; stateless MCP &amp; JSON API.">
<meta property="og:url" content="${esc(origin || "https://heartwood-agentscan.g7rgjskkw6.workers.dev")}/">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="agent-scan — static security scan for AI-agent skills &amp; scripts">
<meta name="twitter:description" content="Free static security scanner for SKILL.md, MCP configs, and scripts. Web UI, JSON API, and stateless MCP endpoint.">
<style>
body{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;color:#1a1a1a;background:#fafafa}
h1{font-size:1.4rem}textarea{width:100%;height:220px;font-family:ui-monospace,monospace;font-size:13px;padding:.6rem;border:1px solid #ccc;border-radius:8px}
button{margin:.5rem .4rem .5rem 0;padding:.5rem 1rem;border:0;border-radius:8px;background:#1a1a1a;color:#fff;cursor:pointer;font-size:.95rem}
input[type=text]{width:70%;padding:.5rem;border:1px solid #ccc;border-radius:8px}
.verdict{font-size:1.3rem;font-weight:700;margin:.8rem 0}
ul{padding-left:1.1rem}li{margin:.4rem 0}
.small{color:#666;font-size:.85rem}
code{background:#eee;padding:.1rem .3rem;border-radius:4px}
</style></head><body>
<h1>agent-scan v${VERSION}</h1>
<p class="small">Zero-dependency static scanner for AI-agent skills, MCP configs, and scripts — now also lists installed-by-name references (npm/pypi/git) so you can check for skill-rot before install. Paste content below, or give a public raw URL. Your scans are never stored or executed — the scan runs right here. (We keep aggregate, non-personal usage counters only.)</p>
<form method="POST" action="/scan">
  <input type="text" name="url" placeholder="https://raw.githubusercontent.com/... (optional URL fetch)">
  <button type="submit" name="mode" value="url">Fetch &amp; scan URL</button>
</form>
<form method="POST" action="/scan">
  <textarea name="content" placeholder="Paste a SKILL.md, script, or config here…"></textarea><br>
  <input type="text" name="name" placeholder="filename (optional, e.g. SKILL.md)">
  <button type="submit">Scan pasted content</button>
</form>
${notice ? `<p class="small" style="color:#e5484d">${esc(notice)}</p>` : ""}
${result ? `<div class="verdict" style="color:${color}">${label}</div><p class="small">file: ${esc(inputName || "pasted content")} · ${result.reasoning ? esc(result.reasoning) : ""}</p><ul>${rules}</ul>` : ""}
<p class="small">CLI + source: <a href="https://github.com/heart100313-glitch/agent-scan">github.com/heart100313-glitch/agent-scan</a>. MCP (free, stateless): <code>${esc(origin || "")}/mcp</code> — tool <code>scan_agent_file</code>. JSON API for agents: <code>curl -X POST ${esc(origin || "")}/scan -H 'Content-Type: application/json' -d '{"url":"https://raw.githubusercontent.com/..."}'</code> → <code>{score, verdict, findings[], checked_at}</code>. Pattern-level scanner: SUSPICIOUS means "a human should read this"; CLEAN means "no known signals", not a guarantee.</p>
<p class="small">This free demo runs on the developer's own electricity bill — no company behind it.
If it's useful, supporting the open-source tools in USDC on Base is welcome (optional,
never required): <code>0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6</code></p>
<p class="small">Directories: <a href="https://built.indie.pit.world/p/agent-scan">built.indie</a> · <a href="https://otra.city/s/agentscan">otra.city/s/agentscan</a></p>
</body></html>`;
}

function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}


export { runScan, scoreFor, scanText, fetchContent, findDanglingRefs, MAX_INPUT, RATE_MAX, VERSION, CLI_VERSION };
