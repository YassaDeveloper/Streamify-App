import { resolveMx } from "node:dns/promises";

const DOMAIN_REGEX = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const DNS_TIMEOUT_MS = 4000;

function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("DNS timeout")), ms);
    if (typeof timer.unref === "function") timer.unref();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

export function extractEmailDomain(email) {
  const at = email.lastIndexOf("@");
  return at > 0 ? email.slice(at + 1).toLowerCase() : "";
}

/**
 * Checks that the email domain is syntactically valid and has at least one MX
 * record. Rejects domains that cannot receive mail (e.g. example.invalid).
 */
export async function hasValidMailDomain(email) {
  const domain = extractEmailDomain(String(email || ""));
  if (!DOMAIN_REGEX.test(domain)) return false;
  try {
    const records = await withTimeout(resolveMx(domain), DNS_TIMEOUT_MS);
    return (
      Array.isArray(records) &&
      records.some(
        (r) => typeof r?.exchange === "string" && r.exchange.length > 0 && r.exchange !== "."
      )
    );
  } catch {
    return false;
  }
}
