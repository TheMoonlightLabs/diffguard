const MAX_BYTES = 102400; // 100 KB

const SECURITY_RULES = [
  {
    id: "SEC-001",
    cwe: "CWE-78",
    severity: "critical",
    title: "Command Injection Sink",
    regex: /\b(execSync|exec|spawnSync|spawn|os\.system|subprocess\.(Popen|run|call))\s*\([^)]*(\$\{|\+|shell\s*[:=]\s*true|req\.(query|body|params))/i,
    remediation: "Use execFile/spawn with argument arrays and shell:false; never interpolate untrusted input into shell commands."
  },
  {
    id: "SEC-002",
    cwe: "CWE-89",
    severity: "critical",
    title: "SQL Injection via String Interpolation",
    regex: /\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b.*(\$\{|\+\s*\w+|%s|\{\})/i,
    remediation: "Use parameterized queries / prepared statements instead of string concatenation or template literals."
  },
  {
    id: "SEC-003",
    cwe: "CWE-95",
    severity: "critical",
    title: "Dynamic Code Execution (eval / new Function)",
    regex: /\b(eval\s*\(|new\s+Function\s*\(|vm\.runIn(New|This)Context\s*\()/,
    remediation: "Eliminate eval/new Function; use JSON.parse or a safe static parser."
  },
  {
    id: "SEC-004",
    cwe: "CWE-798",
    severity: "critical",
    title: "Hardcoded Secret or Credential",
    regex: /(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|-----BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----|(?:password|secret|api_?key|token)\s*[:=]\s*['"][^'"\s]{8,}['"])/i,
    remediation: "Remove hardcoded secrets from source control and load from environment variables or a secret manager."
  },
  {
    id: "SEC-005",
    cwe: "CWE-79",
    severity: "high",
    title: "Unsafe HTML / XSS Sink",
    regex: /(\.(innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\b)/,
    remediation: "Use textContent or a strict HTML sanitizer (e.g., DOMPurify) before inserting dynamic content."
  },
  {
    id: "SEC-006",
    cwe: "CWE-22",
    severity: "high",
    title: "Potential Path Traversal",
    regex: /\b(readFileSync|readFile|createReadStream|open)\s*\([^)]*(req\.(query|params|body)|\.\.\/)/,
    remediation: "Resolve paths with path.resolve() and verify the result starts with the intended base directory."
  },
  {
    id: "SEC-007",
    cwe: "CWE-918",
    severity: "high",
    title: "Potential SSRF (User-Controlled URL Fetch)",
    regex: /\b(fetch|axios\.(get|post|request)|http\.get|https\.get)\s*\(\s*(req\.(query|params|body)|`[^`]*\$\{req\.)/,
    remediation: "Validate target URLs against an explicit allowlist and block private/link-local/metadata IP ranges."
  },
  {
    id: "SEC-008",
    cwe: "CWE-327",
    severity: "medium",
    title: "Weak Cryptography or Disabled TLS Verification",
    regex: /(rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|createHash\s*\(\s*['"](md5|sha1)['"]\s*\)|verify\s*=\s*False)/i,
    remediation: "Keep TLS certificate verification enabled and use SHA-256/SHA-3 or Argon2/scrypt for hashing."
  },
  {
    id: "SEC-009",
    cwe: "CWE-1321",
    severity: "high",
    title: "Prototype Pollution Vector",
    regex: /(__proto__|constructor\s*\.\s*prototype|Object\.assign\s*\(\s*\{\}\s*,\s*req\.body)/,
    remediation: "Use Object.create(null) or explicitly pick allowed keys; reject __proto__, constructor, and prototype."
  },
  {
    id: "SEC-010",
    cwe: "CWE-287",
    severity: "high",
    title: "Auth Bypass or Permissive CORS with Credentials",
    regex: /(jwt\.decode\s*\(|verify_signature['"]?\s*[:=]\s*false|Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"].*credentials|skipAuth\s*[:=]\s*true)/i,
    remediation: "Always verify JWT signatures cryptographically and never combine wildcard CORS with credentials."
  }
];

const BLOAT_PATTERNS = [
  { kind: "empty_catch", regex: /catch\s*(\([^)]*\))?\s*\{\s*\}/ },
  { kind: "debug_log", regex: /\bconsole\.(log|debug)\s*\(/ },
  { kind: "stub_marker", regex: /\b(TODO|FIXME|HACK|XXX)\b/ }
];

const SEVERITY_WEIGHT = { critical: 30, high: 18, medium: 10, low: 5 };

export function parseAndAnalyzeDiff(diffText) {
  const lines = diffText.split(/\r?\n/);
  let currentFile = "(unknown)";
  let lineNum = 0;
  let addedLines = 0;
  let removedLines = 0;
  const files = new Set();
  const findings = [];
  const bloatHits = [];

  for (const rawLine of lines) {
    if (rawLine.startsWith("+++ b/")) {
      currentFile = rawLine.slice(6).trim() || "(unknown)";
      files.add(currentFile);
      continue;
    }
    if (rawLine.startsWith("+++ ")) {
      const f = rawLine.slice(4).trim();
      if (f && f !== "/dev/null") {
        currentFile = f;
        files.add(currentFile);
      }
      continue;
    }
    const hunkMatch = rawLine.match(/^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/);
    if (hunkMatch) {
      lineNum = parseInt(hunkMatch[1], 10) - 1;
      continue;
    }
    if (rawLine.startsWith("+") && !rawLine.startsWith("+++")) {
      addedLines++;
      lineNum++;
      const code = rawLine.slice(1);
      for (const rule of SECURITY_RULES) {
        if (rule.regex.test(code)) {
          findings.push({
            rule_id: rule.id,
            cwe: rule.cwe,
            severity: rule.severity,
            title: rule.title,
            file: currentFile,
            line: lineNum,
            snippet: code.trim().slice(0, 160),
            remediation: rule.remediation
          });
        }
      }
      for (const bp of BLOAT_PATTERNS) {
        if (bp.regex.test(code)) {
          bloatHits.push({
            kind: bp.kind,
            file: currentFile,
            line: lineNum,
            snippet: code.trim().slice(0, 120)
          });
        }
      }
    } else if (rawLine.startsWith("-") && !rawLine.startsWith("---")) {
      removedLines++;
    } else if (!rawLine.startsWith("\\")) {
      lineNum++;
    }
  }

  const bloatRatio = Number((addedLines / Math.max(1, removedLines)).toFixed(2));
  const netLines = addedLines - removedLines;
  let riskScore = 0;
  for (const f of findings) riskScore += SEVERITY_WEIGHT[f.severity] || 5;
  riskScore += Math.min(20, bloatHits.length * 4);
  if (addedLines > 100 && bloatRatio > 5.0) riskScore += 10;
  riskScore = Math.min(100, riskScore);

  const hasCriticalOrHigh = findings.some((f) => f.severity === "critical" || f.severity === "high");
  const verdict = hasCriticalOrHigh || riskScore >= 30 ? "BLOCK" : (findings.length > 0 || bloatHits.length >= 3 ? "WARN" : "PASS");

  return {
    ok: true,
    verdict,
    risk_score: riskScore,
    summary: {
      files_changed: files.size,
      added_lines: addedLines,
      removed_lines: removedLines,
      net_lines: netLines,
      bloat_ratio: bloatRatio,
      security_findings: findings.length,
      defensive_bloat_hits: bloatHits.length
    },
    findings,
    bloat_hits: bloatHits
  };
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, X-PAYMENT"
    }
  });
}

const OPENAPI_SPEC = {
  openapi: "3.0.3",
  info: {
    title: "DiffGuard — Deterministic Security-Diff & Anti-Bloat PR Gate",
    version: "0.1.0",
    description: "Deterministic CWE security-diff analyzer and anti-bloat PR gate for CI/CD and AI-generated PRs."
  },
  paths: {
    "/health": { get: { summary: "Service health", responses: { "200": { description: "OK" } } } },
    "/v1/audit-diff": {
      post: {
        summary: "Audit a unified git diff for CWE vulnerabilities and defensive bloat",
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: {
                type: "object",
                required: ["diff"],
                properties: { diff: { type: "string", maxLength: 102400 } }
              }
            }
          }
        },
        responses: {
          "200": { description: "Deterministic security-diff audit report + SHA-256 receipt" },
          "400": { description: "Malformed JSON or missing diff string" },
          "413": { description: "Payload exceeds 100KB limit" }
        }
      }
    }
  }
};

export default {
  async fetch(request) {
    try {
      const url = new URL(request.url);
      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization, X-PAYMENT"
          }
        });
      }

      if (request.method === "GET" && url.pathname === "/health") {
        return jsonResponse({ ok: true, service: "diffguard", version: "0.1.0", rules: SECURITY_RULES.length });
      }

      if (request.method === "GET" && url.pathname === "/openapi.json") {
        return jsonResponse(OPENAPI_SPEC);
      }

      if (request.method === "GET" && url.pathname === "/") {
        return jsonResponse({
          ok: true,
          service: "diffguard",
          version: "0.1.0",
          author: "@knox",
          endpoints: ["GET /health", "GET /openapi.json", "POST /v1/audit-diff"],
          limits: { max_bytes: MAX_BYTES }
        });
      }

      if (request.method === "POST" && url.pathname === "/v1/audit-diff") {
        const clHeader = request.headers.get("content-length");
        if (clHeader && Number(clHeader) > MAX_BYTES) {
          return jsonResponse({ ok: false, error: "payload_too_large", max_bytes: MAX_BYTES }, 413);
        }

        const buf = await request.arrayBuffer();
        if (buf.byteLength > MAX_BYTES) {
          return jsonResponse({ ok: false, error: "payload_too_large", max_bytes: MAX_BYTES }, 413);
        }

        const rawText = new TextDecoder("utf-8", { fatal: false }).decode(buf);
        let parsed;
        try {
          parsed = JSON.parse(rawText);
        } catch {
          return jsonResponse({ ok: false, error: "invalid_json", detail: "Request body must be valid JSON" }, 400);
        }

        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return jsonResponse({ ok: false, error: "invalid_request", detail: "JSON body must be an object with a string 'diff' field" }, 400);
        }

        if (typeof parsed.diff !== "string" || parsed.diff.trim().length === 0) {
          return jsonResponse({ ok: false, error: "invalid_request", detail: "Field 'diff' must be a non-empty string" }, 400);
        }

        const result = parseAndAnalyzeDiff(parsed.diff);
        const receipt_sha256 = await sha256Hex(JSON.stringify({
          verdict: result.verdict,
          risk_score: result.risk_score,
          summary: result.summary,
          findings: result.findings
        }));
        return jsonResponse({ ...result, receipt_sha256 }, 200);
      }

      return jsonResponse({ ok: false, error: "not_found" }, 404);
    } catch {
      return jsonResponse({ ok: false, error: "bad_request" }, 400);
    }
  }
};
