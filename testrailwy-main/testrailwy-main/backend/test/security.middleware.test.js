import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import express from "express";
import { safeJsonBodyErrors, securityHeaders } from "../src/middleware/security.js";
import { csrfOriginGuard, allowedOriginsFromEnv } from "../src/middleware/csrf.js";

function runHeaders() {
  const headers = new Map();
  const res = { setHeader: (name, value) => headers.set(name.toLowerCase(), value) };
  let called = false;
  securityHeaders()({}, res, () => { called = true; });
  return { headers, called };
}

function runGuard(guard, { method = "POST", path = "/api/auth/logout", headers = {} } = {}) {
  let nextCalled = false;
  let statusCode = 200;
  let body = null;
  const req = { method, path, headers: { host: "streamify-app-production.up.railway.app", ...headers } };
  const res = {
    status(code) { statusCode = code; return this; },
    json(payload) { body = payload; return this; },
  };
  guard(req, res, () => { nextCalled = true; });
  return { nextCalled, statusCode, body };
}

test("security headers: CSP and HSTS are sent even when TLS terminates at the proxy", () => {
  const { headers, called } = runHeaders();
  assert.equal(called, true);
  assert.match(headers.get("content-security-policy"), /default-src 'self'/);
  assert.match(headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.equal(headers.get("strict-transport-security"), "max-age=15552000; includeSubDomains");
  assert.equal(headers.get("x-content-type-options"), "nosniff");
  assert.equal(headers.get("x-frame-options"), "DENY");
});

test("malformed JSON gets a generic 400 without parser details", async () => {
  const app = express();
  app.use(express.json({ limit: "256kb" }));
  app.use(safeJsonBodyErrors);
  app.post("/api/auth/login", (_req, res) => res.status(200).json({ ok: true }));

  const server = await new Promise((resolve) => {
    const listener = app.listen(0, "127.0.0.1", () => resolve(listener));
  });
  try {
    const response = await new Promise((resolve, reject) => {
      const body = "{invalid-json";
      const request = http.request(
        {
          host: "127.0.0.1",
          port: server.address().port,
          path: "/api/auth/login",
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
            Connection: "close",
          },
        },
        (res) => {
          let text = "";
          res.setEncoding("utf8");
          res.on("data", (chunk) => (text += chunk));
          res.on("end", () => resolve({ status: res.statusCode, text }));
        }
      );
      request.on("error", reject);
      request.end(body);
    });

    assert.equal(response.status, 400);
    assert.deepEqual(JSON.parse(response.text), { message: "Invalid JSON body" });
    assert.doesNotMatch(response.text, /position|line|column|SyntaxError/i);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

test("csrf: safe methods are untouched", () => {
  const guard = csrfOriginGuard({ allowedOrigins: [] });
  const result = runGuard(guard, { method: "GET", headers: { origin: "https://evil.example" } });
  assert.equal(result.nextCalled, true);
});

test("csrf: same-origin and allow-listed origins pass", () => {
  const guard = csrfOriginGuard({ allowedOrigins: ["http://localhost:5173"] });
  assert.equal(runGuard(guard, { headers: { origin: "https://streamify-app-production.up.railway.app" } }).nextCalled, true);
  assert.equal(runGuard(guard, { headers: { origin: "http://localhost:5173" } }).nextCalled, true);
  assert.equal(runGuard(guard, { headers: { referer: "https://streamify-app-production.up.railway.app/settings" } }).nextCalled, true);
});

test("csrf: forged Origin/Referer/null are rejected with 403", () => {
  const guard = csrfOriginGuard({ allowedOrigins: ["http://localhost:5173"] });
  for (const headers of [
    { origin: "https://evil.example" },
    { origin: "null" },
    { referer: "https://evil.example/attack.html" },
    { "sec-fetch-site": "cross-site" },
    { origin: "https://streamify-app-production.up.railway.app.evil.example" },
  ]) {
    const result = runGuard(guard, { headers });
    assert.equal(result.nextCalled, false, JSON.stringify(headers));
    assert.equal(result.statusCode, 403);
    assert.deepEqual(result.body, { message: "Cross-site request blocked" });
  }
});

test("csrf: non-browser requests without Origin/Referer still pass (curl/API clients)", () => {
  const guard = csrfOriginGuard({ allowedOrigins: [] });
  assert.equal(runGuard(guard, { headers: {} }).nextCalled, true);
});

test("csrf: Stream webhook keeps its own HMAC authentication", () => {
  const guard = csrfOriginGuard({ allowedOrigins: [] });
  const result = runGuard(guard, { path: "/api/webhooks/stream", headers: { "sec-fetch-site": "cross-site" } });
  assert.equal(result.nextCalled, true);
});

test("csrf: allowed origins come from CORS_ORIGIN, APP_URL and Railway domain", () => {
  const origins = allowedOriginsFromEnv({
    CORS_ORIGIN: "http://localhost:5173, https://app.example.com/",
    APP_URL: "https://streamify.example.com/",
    RAILWAY_PUBLIC_DOMAIN: "streamify-app-production.up.railway.app",
  });
  assert.ok(origins.includes("http://localhost:5173"));
  assert.ok(origins.includes("https://app.example.com"));
  assert.ok(origins.includes("https://streamify.example.com"));
  assert.ok(origins.includes("https://streamify-app-production.up.railway.app"));
});
