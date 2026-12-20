/**
 * ============================================================================
 *  Streamify — Application Server (HTTP over TLS by default)
 * ============================================================================
 *  Security stack wired here:
 *   - TLS 1.2+/1.3 (auto-managed self-signed CA for dev; env TLS_CERT/TLS_KEY
 *     for real certificates in production; TLS_ENABLED=off to disable)
 *   - hardened security headers (+ HSTS + CSP when TLS)
 *   - two-tier token-bucket rate limiting (global + auth)
 *   - JSON body cap, request timeouts, keep-alive tuning
 *   - RS256 (RSA-3072) signed JWT sessions
 *   - encrypted-at-rest /uploads with on-the-fly decryption route
 *   - graceful shutdown (SIGINT/SIGTERM)
 * ============================================================================
 */

import http from "http";
import https from "https";
import express from "express";
import "dotenv/config";
import cookieParser from "cookie-parser";
import cors from "cors";
import path from "path";

import authRoutes from "./routes/auth.route.js";
import userRoutes from "./routes/user.route.js";
import chatRoutes from "./routes/chat.route.js";
import cryptoRoutes from "./routes/crypto.route.js";
import uploadsRoutes from "./routes/uploads.route.js";

import { connectDB } from "./lib/db.js";
import { loadMasterKey, loadJwtKeyPair, loadTlsBundle, tlsCertFingerprint } from "./lib/crypto/keys.js";
import {
  securityHeaders,
  safeJsonBodyErrors,
  apiNoCache,
  makeRequestTimeout,
} from "./middleware/security.js";
import { csrfOriginGuard, allowedOriginsFromEnv } from "./middleware/csrf.js";
import { createRateLimiter } from "./middleware/rateLimiter.js";
import { audit } from "./lib/audit.js";
import { streamWebhook } from "./lib/emailAlerts.js";

const app = express();
const PORT = process.env.PORT || 5001;
const HOST = process.env.HOST || "0.0.0.0";
// TLS policy: "always" forces it even in dev; default = on in production only;
// "off" disables it entirely (never recommended outside throwaway test boxes).
const TLS_ENABLED =
  process.env.TLS_ENABLED === "always" ||
  (!process.env.TLS_ENABLED && process.env.NODE_ENV === "production");

const __dirname = path.resolve();

/* ------------------------- CORS (least-privilege origins) ------------------- */
const allowedOrigins = allowedOriginsFromEnv();

app.use(
  cors({
    origin(origin, callback) {
      // Same-origin / curl requests have no Origin header.
      if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
      return callback(null, false);
    },
    credentials: true, // allow frontend to send cookies
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    maxAge: 600,
  })
);

/* Stream webhook (needs the RAW body for its HMAC signature, so it is mounted
   before express.json and verified itself — unsigned requests get 401). */
app.post("/api/webhooks/stream", express.raw({ type: "*/*", limit: "1mb" }), streamWebhook);

/* ------------------------------ body + cookies ------------------------------ */
app.use(express.json({ limit: "256kb" })); // tight body cap → anti-DoS
app.use(safeJsonBodyErrors);
app.use(cookieParser());

/* --------------------------- security middleware ---------------------------- */
// Behind a managed reverse proxy (Railway/Hikari, Render, nginx) the socket
// peer is the proxy, so `req.ip` would otherwise be the proxy's address.
// Railway's edge adds TWO hops: the socket peer plus one internal edge address
// in X-Forwarded-For. Trusting only one hop resolved `req.ip` to the edge node
// (rate-limit buckets were per-node and rotated between cdg1 nodes, giving a
// 2x budget and cross-user collisions). Trusting two hops resolves the real
// client address while ignoring client-supplied entries further left:
//   unset + production  -> 2 hops (Railway edge)
//   TRUST_PROXY=1|true  -> 1 hop (single reverse proxy)
//   TRUST_PROXY=0|false -> disabled (directly exposed production server)
//   TRUST_PROXY=2       -> 2 hops (explicit)
//   TRUST_PROXY=loopback,linklocal,uniquelocal -> Express subnet list
const TRUST_PROXY_RAW = String(process.env.TRUST_PROXY ?? "").trim();
let trustProxy = false;
if (TRUST_PROXY_RAW === "") {
  trustProxy = process.env.NODE_ENV === "production" ? 2 : false;
} else if (TRUST_PROXY_RAW === "0" || TRUST_PROXY_RAW.toLowerCase() === "false") {
  trustProxy = false;
} else if (TRUST_PROXY_RAW.toLowerCase() === "true") {
  trustProxy = true;
} else if (/^\d+$/.test(TRUST_PROXY_RAW)) {
  trustProxy = Number(TRUST_PROXY_RAW);
} else {
  trustProxy = TRUST_PROXY_RAW;
}
if (trustProxy !== false) {
  app.set("trust proxy", trustProxy);
}
app.disable("x-powered-by");
app.use(securityHeaders());
app.use(makeRequestTimeout(45_000));
app.use("/api", apiNoCache);

/* CSRF: reject forged cross-site Origin/Referer on every mutating /api call.
   Covers logout, profile, onboarding, notification-prefs, users, chat, crypto. */
app.use(csrfOriginGuard({ allowedOrigins }));

/* ------------------------------ rate limiting ------------------------------- */
const globalLimiter = createRateLimiter({
  windowMs: 60_000,
  max: 300,
  name: "global",
});
const authLimiter = createRateLimiter({
  windowMs: 5 * 60_000,
  max: 40, // generous for humans, hostile to credential-stuffing bots
  name: "auth",
  // The waiting-device poll has its own bucket; it must not drain auth quota.
  skip: (req) => req.path === "/verification-status",
});
// Per-IP + email login limiter — slows password guessing against one account
// from one address without locking out unrelated users.
const loginLimiter = createRateLimiter({
  windowMs: 15 * 60_000,
  max: 10,
  name: "login",
  keyGenerator: (req) => {
    const ip = req.ip || req.socket?.remoteAddress || "unknown";
    const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase().slice(0, 254) : "";
    return `${ip}|${email}`;
  },
});
const signupLimiter = createRateLimiter({
  windowMs: 10 * 60_000,
  max: 5,
  name: "signup",
});
const verifyLimiter = createRateLimiter({
  windowMs: 15 * 60_000,
  max: 20,
  name: "verify-email",
});
// Polled every few seconds by the device that waits for verification.
const verifyWatchLimiter = createRateLimiter({
  windowMs: 5 * 60_000,
  max: 150,
  name: "verify-watch",
});
app.use("/api", globalLimiter);
app.use("/api/auth", authLimiter);
app.use("/api/auth/login", loginLimiter);
app.use("/api/auth/signup", signupLimiter);
app.use("/api/auth/verify-email", verifyLimiter);
app.use("/api/auth/resend-verification", verifyLimiter);
app.use("/api/auth/verification-status", verifyWatchLimiter);

/* ---------------------------------- routes ---------------------------------- */
app.use("/api/auth", authRoutes);
app.use("/api/users", userRoutes);
app.use("/api/chat", chatRoutes);
app.use("/api/crypto", cryptoRoutes);

// encrypted-at-rest uploads (decrypted on the fly, auth required)
app.use("/uploads", uploadsRoutes);

/* ------------------------------ health endpoint ------------------------------ */
app.get("/api/health", (_req, res) => {
  res.json({ ok: true, tls: TLS_ENABLED, uptime: process.uptime() });
});

// 404 JSON for unknown API paths (never information leaks)
app.use("/api", (_req, res) => res.status(404).json({ message: "Not found" }));

if (process.env.NODE_ENV === "production") {
  app.use(express.static(path.join(__dirname, "../frontend/dist")));

  app.get("*", (req, res) => {
    res.sendFile(path.join(__dirname, "../frontend", "dist", "index.html"));
  });
}

// Global error handler — prevents unhandled controller exceptions from crashing the process.
// Never leaks parser internals, stack traces or raw error messages to clients.
app.use((err, _req, res, _next) => {
  if (res.headersSent) return;
  if (err?.type === "entity.parse.failed" || (err instanceof SyntaxError && err?.status === 400)) {
    return res.status(400).json({ message: "Invalid request body" });
  }
  if (err?.type === "entity.too.large") {
    return res.status(413).json({ message: "Request body too large" });
  }
  const status = Number(err?.status || err?.statusCode) || 500;
  if (status >= 400 && status < 500) {
    return res.status(status).json({ message: "Invalid request" });
  }
  console.error("[server error]:", err?.message || err);
  return res.status(500).json({ message: "Internal Server Error" });
});

/* ------------------------------ transport setup ------------------------------ */
let server;
if (TLS_ENABLED) {
  const tls = loadTlsBundle();
  server = https.createServer({ key: tls.serverKeyPem, cert: tls.serverPem }, app);
  console.log(`[boot] TLS enabled — certificate fingerprint: ${tlsCertFingerprint()}`);
} else {
  if (process.env.NODE_ENV === "production") {
    console.warn("[boot] WARNING: serving plain HTTP in production (TLS_ENABLED=off).");
  } else {
    console.log("[boot] Development mode serving plain HTTP (set TLS_ENABLED=always for local HTTPS).");
  }
  server = http.createServer(app);
}

// hardening the sockets themselves
server.requestTimeout = 65_000; // whole-request cap < idle users
server.headersTimeout = 70_000;
server.keepAliveTimeout = 61_000;
server.timeout = 0; // SSE/WS unaffected; express-level timeout above guards REST
server.on("tlsClientError", (err, socket) => {
  if (socket && socket.writable) socket.destroy();
  console.error("[boot] TLS client error:", err?.message ?? err);
});

/* ------------------------------- boot sequence ------------------------------- */
async function startServer() {
  // Force-cryptographic material so all keys exist & are logged before traffic.
  try {
    loadMasterKey();
    loadJwtKeyPair();
    if (TLS_ENABLED) loadTlsBundle();
  } catch (error) {
    console.error("[boot] cryptographic key initialization failed:", error);
    process.exit(1);
  }

  await connectDB();

  server.listen(PORT, HOST, () => {
    const scheme = TLS_ENABLED ? "https" : "http";
    console.log(`Server is running on ${scheme}://localhost:${PORT}`);
    console.log(
      `Security stack: AES-256-GCM • RSA-3072 OAEP/PSS • SHA-256/HMAC • HKDF • ${TLS_ENABLED ? "TLS1.2+/1.3" : "HTTP(dev)"} — loaded.`
    );
  });

  // security audit marker on boot
  try {
    await audit("server.boot", { meta: { tls: TLS_ENABLED, pid: process.pid } });
  } catch {
    /* audit only when DB is reachable */
  }
}

startServer();

/* ----------------------------- graceful shutdown ----------------------------- */
async function gracefulShutdown(signal) {
  console.log(`\n[boot] ${signal} received — shutting down gracefully…`);
  server.close(() => {
    try {
      mongooseDisconnect();
    } catch { /* ignore */ }
    process.exit(0);
  });
  // force-exit safety net
  setTimeout(() => process.exit(0), 10_000).unref();
}
async function mongooseDisconnect() {
  try {
    const mongoose = (await import("mongoose")).default;
    await mongoose.disconnect();
  } catch { /* ignore */ }
}
process.on("SIGINT", () => gracefulShutdown("SIGINT"));
process.on("SIGTERM", () => gracefulShutdown("SIGTERM"));

process.on("unhandledRejection", (reason) => {
  console.error("[process] unhandledRejection:", reason);
});
process.on("uncaughtException", (err) => {
  console.error("[process] uncaughtException:", err?.message || err);
});
