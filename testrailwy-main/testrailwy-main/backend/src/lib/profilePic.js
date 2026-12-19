/**
 * Validates a profilePic value before it is stored.
 *
 * Allowed values only:
 *   1. Generated initials avatar (our exact SVG template, no scripts/markup).
 *   2. PNG / JPEG / WebP data URI (magic bytes checked, size capped, re-encoded).
 *   3. Encrypted upload path (/uploads/<hex>.e2ee) or same-origin URL to it.
 *
 * Everything else (SVG uploads, arbitrary URLs, JavaScript URIs, HTML, ...)
 * is rejected.
 */

const SVG_DATA_PREFIX = "data:image/svg+xml,";
const SAFE_SVG_TEMPLATE =
  /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" width="128" height="128"><rect width="100%" height="100%" fill="#[0-9A-Fa-f]{6}"\/><text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" font-family="system-ui,-apple-system,sans-serif" font-size="52" font-weight="700" fill="rgba\(255,255,255,0\.95\)">(?:[^<>&]|&(?:amp|lt|gt|quot|#39);){1,24}<\/text><\/svg>$/;

const DATA_URI_REGEX = /^data:image\/(png|jpeg|jpg|webp);base64,([A-Za-z0-9+/]+={0,2})$/;
const UPLOAD_PATH_REGEX = /^\/uploads\/[a-f0-9]{16}\.e2ee$/;
const MAX_VALUE_LENGTH = 3_500_000;
const MAX_DATA_URI_BYTES = 2 * 1024 * 1024;

/** Detect the image type from the first bytes of the buffer. */
export function sniffImageType(buffer) {
  if (
    buffer.length >= 8 &&
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return "image/png";
  }
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "image/jpeg";
  }
  if (
    buffer.length >= 12 &&
    buffer.toString("ascii", 0, 4) === "RIFF" &&
    buffer.toString("ascii", 8, 12) === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

function allowedUploadHosts(req) {
  const hosts = new Set();
  const add = (value) => {
    if (typeof value !== "string" || !value) return;
    try {
      hosts.add(new URL(value.includes("://") ? value : `https://${value}`).host.toLowerCase());
    } catch {
      /* ignore malformed */
    }
  };
  if (req && typeof req.get === "function") add(req.get("host"));
  add(process.env.APP_URL);
  add(process.env.RAILWAY_PUBLIC_DOMAIN);
  return hosts;
}

/**
 * @returns {{ ok: boolean, value?: string }}
 */
export function sanitizeProfilePic(value, req) {
  if (value === undefined || value === null || value === "") {
    return { ok: true, value: "" };
  }
  if (typeof value !== "string" || value.length > MAX_VALUE_LENGTH) {
    return { ok: false };
  }

  // 1. Generated initials avatar (exact safe template only)
  if (value.startsWith(SVG_DATA_PREFIX)) {
    let svg;
    try {
      svg = decodeURIComponent(value.slice(SVG_DATA_PREFIX.length));
    } catch {
      return { ok: false };
    }
    if (!SAFE_SVG_TEMPLATE.test(svg)) return { ok: false };
    return { ok: true, value };
  }

  // 2. Raster image data URI — verify magic bytes and store a canonical copy
  const match = DATA_URI_REGEX.exec(value);
  if (match) {
    const buffer = Buffer.from(match[2], "base64");
    if (buffer.length === 0 || buffer.length > MAX_DATA_URI_BYTES) return { ok: false };
    const mime = sniffImageType(buffer);
    if (!mime) return { ok: false };
    return { ok: true, value: `data:${mime};base64,${buffer.toString("base64")}` };
  }

  // 3. Encrypted upload path or same-origin absolute URL to it
  if (UPLOAD_PATH_REGEX.test(value)) {
    return { ok: true, value };
  }
  if (/^https?:\/\//i.test(value)) {
    try {
      const url = new URL(value);
      if (!UPLOAD_PATH_REGEX.test(url.pathname)) return { ok: false };
      if (url.username || url.password) return { ok: false };
      if (!allowedUploadHosts(req).has(url.host.toLowerCase())) return { ok: false };
      return { ok: true, value: url.href };
    } catch {
      return { ok: false };
    }
  }

  return { ok: false };
}
