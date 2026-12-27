import test from "node:test";
import assert from "node:assert/strict";
import worker, { parseAndAnalyzeDiff } from "../src/worker.mjs";

test("detects critical eval, exec, SQLi, hardcoded secret, and XSS in unified diff", () => {
  const fakeSecret = "sk" + "-1234567890abcdefghijklmnop";
  const diff = `+++ b/src/app.js
@@ -1,2 +1,7 @@
+const apiKey = "${fakeSecret}";
+const out = eval(req.body.expr);
+execSync(\`ls \${req.query.dir}\`);
+db.query("SELECT * FROM users WHERE id=" + userId);
+el.innerHTML = userBio;
+try { run(); } catch (e) {}
`;
  const res = parseAndAnalyzeDiff(diff);
  assert.equal(res.verdict, "BLOCK");
  assert.ok(res.risk_score >= 90);
  const ids = new Set(res.findings.map((f) => f.rule_id));
  assert.ok(ids.has("SEC-001"));
  assert.ok(ids.has("SEC-002"));
  assert.ok(ids.has("SEC-003"));
  assert.ok(ids.has("SEC-004"));
  assert.ok(ids.has("SEC-005"));
  assert.equal(res.summary.defensive_bloat_hits, 1);
});

test("passes clean diff with PASS verdict", () => {
  const diff = `+++ b/src/math.js
@@ -1,2 +1,3 @@
-export const add = (a, b) => a + b;
+export const add = (a, b) => Number(a) + Number(b);
`;
  const res = parseAndAnalyzeDiff(diff);
  assert.equal(res.verdict, "PASS");
  assert.equal(res.findings.length, 0);
  assert.equal(res.summary.bloat_ratio, 1);
});

test("worker enforces 413 >100KB, 400 malformed/null/array JSON, and 200 valid diff", async () => {
  // /health
  const h = await worker.fetch(new Request("https://example.com/health"));
  assert.equal(h.status, 200);
  assert.equal((await h.json()).rules, 10);

  // /openapi.json
  const oa = await worker.fetch(new Request("https://example.com/openapi.json"));
  assert.equal(oa.status, 200);

  // 413 > 100KB
  const huge = JSON.stringify({ diff: "a".repeat(105000) });
  const r413 = await worker.fetch(new Request("https://example.com/v1/audit-diff", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: huge
  }));
  assert.equal(r413.status, 413);

  // 400 malformed JSON
  const rBad = await worker.fetch(new Request("https://example.com/v1/audit-diff", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{bad json"
  }));
  assert.equal(rBad.status, 400);

  // 400 null body
  const rNull = await worker.fetch(new Request("https://example.com/v1/audit-diff", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "null"
  }));
  assert.equal(rNull.status, 400);

  // 400 array body
  const rArr = await worker.fetch(new Request("https://example.com/v1/audit-diff", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "[]"
  }));
  assert.equal(rArr.status, 400);

  // 200 valid diff
  const rOk = await worker.fetch(new Request("https://example.com/v1/audit-diff", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ diff: "+++ b/a.js\n@@ -1 +1 @@\n+eval(x)\n" })
  }));
  assert.equal(rOk.status, 200);
  const body = await rOk.json();
  assert.equal(body.verdict, "BLOCK");
  assert.match(body.receipt_sha256, /^[0-9a-f]{64}$/);
});
