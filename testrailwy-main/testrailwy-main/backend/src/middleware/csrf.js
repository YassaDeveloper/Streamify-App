/**
 * ============================================================================
 *  Streamify — Cross-Site Request Forgery (Origin / Referer) Guard
 * ============================================================================
 *  Rejects state-changing (/api) requests whose browser-supplied Origin or
 *  Referer is not this host or an explicitly allowed CORS/APP origin.
 *
 *  Why: SameSite=Strict cookies + CORS are the first line of defense, but the
 *  API must not accept a forged `Origin: https://evil.example` on cookie-
 *  authenticated mutations (logout, profile update, onboarding, …).
 *
 *  Policy:
 *    - Safe methods (GET/HEAD/OPTIONS) pass through untouched.
 *    - The Stream webhook is verified by its own HMAC signature, not cookies.
 *    - Origin (when present) must be same-host or allow-listed; "null" is
 *      always rejected.
 *    - Otherwise Referer (when present) must be same-host or allow-listed.
 *    - `Sec-Fetch-Site: cross-site` is always rejected.
 *    - Requests with neither Origin nor Referer (curl/server-to-server, no
 *      browser cookies attached by a third-party site) pass, so CLI clients
 *      and tests are unaffected. Browsers always attach Origin to cross-site
 *      POST/PUT/PATCH/DELETE requests.
 * ============================================================================
 */

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/** Normalize an origin/URL string to its scheme://host[:port] origin. */
function toOrigin(value) {
  if (typeof value !== "string" || !value) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return url;
  } catch {
    return null;
  }
}

/**
 * Build the allowed-origin list from the same env vars that drive CORS,
 * plus APP_URL and Railway's public domain when present.
 */
export function allowedOriginsFromEnv(env = process.env) {
  const raw = [];
  const cors = String(env.CORS_ORIGIN || "http://localhost:5173,http://localhost:8888");
  raw.push(...cors.split(","));

  if (env.APP_URL) raw.push(env.APP_URL);
  if (env.RAILWAY_PUBLIC_DOMAIN) {
    raw.push(
      env.RAILWAY_PUBLIC_DOMAIN.startsWith("http")
        ? env.RAILWAY_PUBLIC_DOMAIN
        : `https://${env.RAILWAY_PUBLIC_DOMAIN}`
    );
  }

  const origins = new Set();
  for (const entry of raw) {
    const url = toOrigin(entry.trim());
    if (url) origins.add(url.origin);
  }
  return [...origins];
}

export function csrfOriginGuard({ allowedOrigins = [] } = {}) {
  const allow = new Set(
    allowedOrigins.map((entry) => toOrigin(entry)?.origin).filter(Boolean)
  );

  return function csrfOriginGuardMiddleware(req, res, next) {
    if (!MUTATING_METHODS.has(String(req.method || "").toUpperCase())) {
      return next();
    }

    const path = String(req.path || "");
    // Stream chat webhook authenticates with its HMAC signature, not cookies.
    if (path === "/api/webhooks/stream" || path.startsWith("/api/webhooks/")) {
      return next();
    }

    const requestHost = String(req.headers.host || "").toLowerCase();
    const isAllowedUrl = (url) => {
      if (!url) return false;
      if (allow.has(url.origin)) return true;
      // Same host as the request (normal SPA usage). Behind a TLS-terminating
      // proxy Express may see http while the browser Origin is https, so only
      // the host[:port] is compared for the same-origin case.
      return Boolean(requestHost) && url.host.toLowerCase() === requestHost;
    };

    const originHeader = req.headers.origin;
    if (originHeader !== undefined) {
      // "null" (sandboxed iframes / data: pages / redirects) is never trusted.
      const originUrl = originHeader === "null" ? null : toOrigin(originHeader);
      if (!isAllowedUrl(originUrl)) {
        return res.status(403).json({ message: "Cross-site request blocked" });
      }
    } else if (req.headers.referer) {
      if (!isAllowedUrl(toOrigin(req.headers.referer))) {
        return res.status(403).json({ message: "Cross-site request blocked" });
      }
    }

    // Sec-Fetch-Site is set by the browser and cannot be forged by scripts.
    if (String(req.headers["sec-fetch-site"] || "").toLowerCase() === "cross-site") {
      return res.status(403).json({ message: "Cross-site request blocked" });
    }

    return next();
  };
}
