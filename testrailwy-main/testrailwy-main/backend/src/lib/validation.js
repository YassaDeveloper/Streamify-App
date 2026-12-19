import { createHash } from "node:crypto";

/** True only for real strings inside the allowed length range. */
export function isString(value, { min = 0, max = 1000 } = {}) {
  return typeof value === "string" && value.length >= min && value.length <= max;
}

/** True for a string that has non-whitespace content. */
export function isNonEmptyString(value, { max = 1000 } = {}) {
  return typeof value === "string" && value.trim().length > 0 && value.length <= max;
}

/** Escape user input before using it inside a RegExp. */
export function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function sha256Hex(value) {
  return createHash("sha256").update(String(value)).digest("hex");
}
