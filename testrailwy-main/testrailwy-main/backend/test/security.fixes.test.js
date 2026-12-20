import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import express from "express";
import { createRateLimiter } from "../src/middleware/rateLimiter.js";
import {
  createUnknownAccountLockout,
  LOGIN_LOCK_MS,
} from "../src/lib/accountLockout.js";
import { sanitizeProfilePic } from "../src/lib/profilePic.js";

function listen(app) {
  return new Promise((resolve) => {
    const server = app.listen(0, "127.0.0.1", () => resolve(server));
  });
}

function post(port, path, headers = {}) {
  return new Promise((resolve, reject) => {
    const body = "{}";
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        path,
        method: "POST",
        agent: false,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(body),
          Connection: "close",
          ...headers,
        },
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve(res.statusCode));
      }
    );
    req.on("error", reject);
    req.end(body);
  });
}

test("rate limiter: Railway two-hop chain resolves the real client IP, not the edge node", async () => {
  const app = express();
  app.set("trust proxy", 2);
  app.use(createRateLimiter({ windowMs: 60_000, max: 3, name: "test-railway" }));
  app.post("/login", (_req, res) => res.status(401).json({ message: "bad" }));
  const server = await listen(app);
  const port = server.address().port;
  try {
    // XFF = "<real client>, <edge node>". The edge node may change between
    // requests; the bucket must follow the real client address.
    const chain = [
      "203.0.113.10, 10.0.0.5",
      "203.0.113.10, 10.0.0.6",
      "203.0.113.10, 10.0.0.7",
    ];
    const statuses = [];
    for (const xff of chain) statuses.push(await post(port, "/login", { "X-Forwarded-For": xff }));
    assert.deepEqual(statuses, [401, 401, 401]);

    // A client-supplied left-most entry cannot reset or evade the bucket.
    assert.equal(
      await post(port, "/login", { "X-Forwarded-For": "198.51.100.99, 203.0.113.10, 10.0.0.8" }),
      429
    );
    // Another real client keeps its own bucket.
    assert.equal(await post(port, "/login", { "X-Forwarded-For": "203.0.113.11, 10.0.0.8" }), 401);
  } finally {
    server.close();
  }
});

test("rate limiter: behind a trusted proxy, buckets follow the client XFF address", async () => {
  const app = express();
  app.set("trust proxy", 1);
  app.use(createRateLimiter({ windowMs: 60_000, max: 3, name: "test-trust" }));
  app.post("/login", (_req, res) => res.status(401).json({ message: "bad" }));
  const server = await listen(app);
  const port = server.address().port;
  try {
    const statuses = [];
    for (let i = 0; i < 3; i++) {
      statuses.push(await post(port, "/login", { "X-Forwarded-For": "203.0.113.10" }));
    }
    assert.deepEqual(statuses, [401, 401, 401]);

    // A client-supplied left-hand entry cannot reset the bucket: Express takes
    // the right-most hop added by the trusted proxy.
    assert.equal(
      await post(port, "/login", { "X-Forwarded-For": "198.51.100.99, 203.0.113.10" }),
      429
    );
    // A different real client address gets its own bucket.
    assert.equal(await post(port, "/login", { "X-Forwarded-For": "203.0.113.11" }), 401);
  } finally {
    server.close();
  }
});

test("rate limiter: without trust proxy, X-Forwarded-For cannot rotate buckets", async () => {
  const app = express();
  app.use(createRateLimiter({ windowMs: 60_000, max: 3, name: "test-no-trust" }));
  app.post("/login", (_req, res) => res.status(401).json({ message: "bad" }));
  const server = await listen(app);
  const port = server.address().port;
  try {
    const statuses = [];
    for (let i = 0; i < 4; i++) {
      statuses.push(
        await post(port, "/login", { "X-Forwarded-For": `198.51.100.${i + 1}` })
      );
    }
    assert.deepEqual(statuses, [401, 401, 401, 429]);
  } finally {
    server.close();
  }
});

test("unknown-email lockout mirrors the real account policy (5 failures -> 429)", () => {
  const lockout = createUnknownAccountLockout();
  for (let i = 0; i < 5; i++) {
    assert.equal(lockout.isLocked("email-hmac"), false);
    lockout.recordFailure("email-hmac");
  }
  assert.equal(lockout.isLocked("email-hmac"), true);
  assert.equal(lockout.isLocked("another-hmac"), false);
});

test("unknown-email lockout expires after the lock window and resets attempts", () => {
  let t = 1_000;
  const lockout = createUnknownAccountLockout({ now: () => t });
  for (let i = 0; i < 5; i++) lockout.recordFailure("email-hmac");
  assert.equal(lockout.isLocked("email-hmac"), true);
  t += LOGIN_LOCK_MS + 1;
  assert.equal(lockout.isLocked("email-hmac"), false);
  lockout.recordFailure("email-hmac");
  assert.equal(lockout.isLocked("email-hmac"), false);
});

test("unknown-email lockout stays bounded under many distinct addresses", () => {
  const lockout = createUnknownAccountLockout({ maxEntries: 50 });
  for (let i = 0; i < 200; i++) lockout.recordFailure(`email-${i}`);
  assert.equal(lockout.size(), 50);
});

test("group image sanitizer rejects arbitrary URLs and accepts app upload paths", () => {
  const req = { get: (name) => name === "host" ? "streamify.example" : undefined };
  assert.deepEqual(sanitizeProfilePic("", req), { ok: true, value: "" });
  assert.equal(sanitizeProfilePic("https://attacker.example/pixel.png", req).ok, false);
  assert.deepEqual(sanitizeProfilePic("/uploads/0123456789abcdef.e2ee", req), {
    ok: true,
    value: "/uploads/0123456789abcdef.e2ee",
  });
  assert.equal(
    sanitizeProfilePic("data:image/svg+xml,%3Csvg%3E%3Cscript%3E1%3C/script%3E%3C/svg%3E", req).ok,
    false
  );
});
