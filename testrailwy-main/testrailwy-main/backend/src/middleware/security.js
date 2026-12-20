/**
 * ============================================================================
 *  Streamify — HTTP Security Headers (helmet-equivalent)
 * ============================================================================
 *  Sets a hardened header set on every response:
 *    - HSTS (always — TLS may be terminated by the edge proxy, e.g. Railway,
 *      while this process only sees plain HTTP from the proxy)
 *    - X-Content-Type-Options, X-Frame-Options, Referrer-Policy,
 *      Permissions-Policy, COOP/CORP, cache hygiene & nostore for APIs
 *    - CSP in every environment (strict; protects the SPA served by this
 *      process even when TLS ends at the proxy)
 *  This complements — never replaces — TLS + cookies' httpOnly/sameSite.
 * ============================================================================
 */

export function securityHeaders() {
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob: https:",
    "media-src 'self' blob: https:",
    "connect-src 'self' wss: https:",
    "worker-src 'self' blob:",
    "font-src 'self' data:",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
  ].join("; ");

  return function securityHeadersMiddleware(_req, res, next) {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader(
      "Permissions-Policy",
      "camera=(self), microphone=(self), geolocation=(), payment=(), usb=()"
    );
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-site");
    res.setHeader("X-DNS-Prefetch-Control", "off");

    // Edge proxies (Railway, etc.) terminate TLS and forward HTTP to this
    // process, so these must not depend on the app's own TLS listener.
    // Browsers ignore HSTS when it arrives over plain HTTP, so sending it
    // unconditionally is safe for local development too.
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=15552000; includeSubDomains"
    );
    res.setHeader("Content-Security-Policy", csp);

    next();
  };
}

/** Return safe JSON errors without forwarding parser internals to clients. */
export function safeJsonBodyErrors(error, _req, res, next) {
  if (error?.type === "entity.parse.failed") {
    return res.status(400).json({ message: "Invalid JSON body" });
  }
  if (error?.type === "entity.too.large") {
    return res.status(413).json({ message: "Request body too large" });
  }
  return next(error);
}

/** Standard API hygiene: no-sniff + no-cache for API responses. */
export function apiNoCache(_req, res, next) {
  res.setHeader("Cache-Control", "no-store, max-age=0");
  next();
}

/** Basic request timeout guard (protects event loop from hung handlers). */
export function makeRequestTimeout(ms = 30_000) {
  return function requestTimeout(_req, res, next) {
    const timer = setTimeout(() => {
      if (!res.writableEnded) {
        res.status(503).json({ message: "Request timeout" });
      }
    }, ms);
    res.on("close", () => clearTimeout(timer));
    next();
  };
}
