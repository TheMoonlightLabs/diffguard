import http from "node:http";
import worker from "./worker.mjs";

const PORT = Number(process.env.PORT || 8787);
const MAX_BYTES = 102400;

const server = http.createServer(async (req, res) => {
  try {
    const chunks = [];
    let total = 0;
    let tooLarge = false;

    for await (const chunk of req) {
      total += chunk.length;
      if (total > MAX_BYTES) {
        tooLarge = true;
        break;
      }
      chunks.push(chunk);
    }

    if (tooLarge) {
      res.writeHead(413, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: "payload_too_large", max_bytes: MAX_BYTES }));
      return;
    }

    const body = chunks.length ? Buffer.concat(chunks) : undefined;
    const url = `http://${req.headers.host || "localhost:" + PORT}${req.url || "/"}`;
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (typeof v === "string") headers.set(k, v);
      else if (Array.isArray(v)) headers.set(k, v.join(", "));
    }
    const webReq = new Request(url, {
      method: req.method,
      headers,
      body: req.method === "GET" || req.method === "HEAD" ? undefined : body
    });
    const webRes = await worker.fetch(webReq);
    const outHeaders = {};
    webRes.headers.forEach((v, k) => { outHeaders[k] = v; });
    res.writeHead(webRes.status, outHeaders);
    const buf = Buffer.from(await webRes.arrayBuffer());
    res.end(buf);
  } catch {
    res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({ ok: false, error: "bad_request" }));
  }
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`DiffGuard listening on http://0.0.0.0:${PORT}`);
});
