#!/usr/bin/env node
import fs from "node:fs";
import crypto from "node:crypto";
import { parseAndAnalyzeDiff } from "../src/worker.mjs";

const args = process.argv.slice(2);
const target = args.find((a) => !a.startsWith("-")) || "-";
const jsonOut = args.includes("--json");
const failOnIdx = args.indexOf("--fail-on");
const failOn = failOnIdx >= 0 ? args[failOnIdx + 1] : "high";

const diffText = target === "-" ? fs.readFileSync(0, "utf8") : fs.readFileSync(target, "utf8");
const result = parseAndAnalyzeDiff(diffText);
const receipt_sha256 = crypto
  .createHash("sha256")
  .update(JSON.stringify({ verdict: result.verdict, risk_score: result.risk_score, summary: result.summary, findings: result.findings }))
  .digest("hex");

if (jsonOut) {
  console.log(JSON.stringify({ ...result, receipt_sha256 }, null, 2));
} else {
  console.log(`DiffGuard Verdict: ${result.verdict} (risk=${result.risk_score}/100, findings=${result.findings.length}, bloat=${result.summary.bloat_ratio}x)`);
  for (const f of result.findings) {
    console.log(`  [${f.severity.toUpperCase()}] ${f.rule_id} (${f.cwe}) ${f.file}:${f.line} — ${f.title}`);
  }
  console.log(`Receipt: ${receipt_sha256}`);
}

const sevRank = { low: 1, medium: 2, high: 3, critical: 4 };
const threshold = sevRank[failOn] || 3;
if (result.findings.some((f) => (sevRank[f.severity] || 0) >= threshold)) {
  process.exit(1);
}
