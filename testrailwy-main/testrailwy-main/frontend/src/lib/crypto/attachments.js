/**
 * ============================================================================
 *  Streamify — SM-1 Encrypted Attachments
 * ============================================================================
 *  Files are encrypted in the browser before a single byte leaves the device.
 *
 *  File frame (per chunk):
 *    [1B version][12B IV][AES-256-GCM ciphertext+tag]   (same frame as core.js)
 *    AAD = "SM-1F|<cid>|<fileId>|<chunkIndex>|<chunkCount>"
 *
 *  Each file gets a fresh random 32-byte key. The key + original name/mime/size
 *  travel ONLY inside the signed SM-1 message envelope (AES-256-GCM under the
 *  channel key), never in Stream attachment fields.
 *
 *  Server-visible attachment fields are intentionally opaque:
 *    { type:"file", asset_url:<ciphertext>, title:"Encrypted attachment N",
 *      mime_type:"application/octet-stream", file_size:<ciphertext bytes> }
 *
 *  Code / executable extensions are rejected before encryption. Everything is
 *  fail-closed: if a file was not encrypted by this module it is never sent.
 * ============================================================================
 */

import {
  aes256GcmSeal,
  aes256GcmOpen,
  importAesKey,
  randomBytes32,
  toB64,
  fromB64,
  utf8,
} from "./core.js";

export const MAX_ATTACHMENT_BYTES = 50 * 1024 * 1024; // 50 MiB per file
export const ATTACHMENT_CHUNK_SIZE = 1024 * 1024; // 1 MiB
export const MAX_ATTACHMENTS_PER_MESSAGE = 10;
const MAX_NAME_CHARS = 90;
const MAX_MIME_CHARS = 60;

/* -------------------------------------------------------------------------- */
/* Extension / type policy                                                     */
/* -------------------------------------------------------------------------- */

/**
 * Source code, scripts and executables are forbidden in encrypted chat.
 * Documents, images, archives and the formats the product supports are allowed.
 */
const BLOCKED_EXTENSIONS = new Set([
  // JavaScript / TypeScript
  "js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts",
  // Systems / backend languages
  "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx", "cs", "java", "kt", "kts",
  "go", "rs", "rb", "php", "pl", "pm", "lua", "r", "swift", "scala", "dart",
  "py", "pyw", "pyc", "pyo", "pyd",
  // Shell / batch / automation
  "sh", "bash", "zsh", "fish", "ksh", "csh", "ps1", "psm1", "psd1", "bat",
  "cmd", "vbs", "vb", "wsf", "wsh", "hta", "au3", "ahk",
  // Web markup / styles / data-config
  "html", "htm", "xhtml", "shtml", "css", "scss", "sass", "less", "styl",
  "vue", "svelte", "astro", "json", "jsonc", "json5", "xml", "xsd", "xsl",
  "xslt", "yml", "yaml", "toml", "ini", "cfg", "conf", "env", "properties",
  "gradle", "groovy", "make", "mk", "cmake", "dockerfile", "sql",
  // Compiled / executable / installer payloads
  "exe", "msi", "msp", "dll", "so", "dylib", "bin", "com", "scr", "pif",
  "cpl", "sys", "drv", "ocx", "vxd", "lnk", "reg", "apk", "ipa", "deb", "rpm",
  "dmg", "iso", "img", "jar", "war", "ear", "class", "o", "obj", "a", "lib",
  "wasm", "crx", "xpi", "phar", "cgi", "jsp", "asp", "aspx",
]);

const BLOCKED_MIME = new Set([
  "text/html",
  "application/xhtml+xml",
  "application/javascript",
  "text/javascript",
  "application/x-javascript",
  "application/x-msdownload",
  "application/x-msdos-program",
  "application/x-executable",
  "application/x-sharedlib",
  "application/vnd.microsoft.portable-executable",
]);

export function fileExtension(name) {
  const base = String(name ?? "").split(/[\\/]/).pop() || "";
  const dot = base.lastIndexOf(".");
  if (dot <= 0 || dot === base.length - 1) return "";
  return base.slice(dot + 1).toLowerCase();
}

export function attachmentPolicy(file) {
  if (!file || typeof file.size !== "number") {
    return { ok: false, reason: "No file selected." };
  }
  if (file.size > MAX_ATTACHMENT_BYTES) {
    return {
      ok: false,
      reason: `Files are limited to ${Math.round(MAX_ATTACHMENT_BYTES / (1024 * 1024))} MB.`,
    };
  }
  const ext = fileExtension(file.name);
  if (ext && BLOCKED_EXTENSIONS.has(ext)) {
    return { ok: false, reason: `Files with the .${ext} extension are not allowed.` };
  }
  const mime = String(file.type || "").toLowerCase();
  if (mime && BLOCKED_MIME.has(mime)) {
    return { ok: false, reason: "This file type is not allowed." };
  }
  return { ok: true };
}

/* -------------------------------------------------------------------------- */
/* Encrypt before upload                                                       */
/* -------------------------------------------------------------------------- */

const fileAad = (cid, id, index, chunks) =>
  `SM-1F|${cid}|${id}|${index}|${chunks}`;

const clampText = (value, max) => String(value ?? "").slice(0, max);

export async function encryptAttachment(file, { cid, id }) {
  const policy = attachmentPolicy(file);
  if (!policy.ok) throw new Error(policy.reason);

  const keyBytes = randomBytes32(32);
  const key = await importAesKey(keyBytes);
  const chunks = Math.max(1, Math.ceil(file.size / ATTACHMENT_CHUNK_SIZE));
  const parts = [];

  for (let index = 0; index < chunks; index += 1) {
    const start = index * ATTACHMENT_CHUNK_SIZE;
    const end = Math.min(file.size, start + ATTACHMENT_CHUNK_SIZE);
    const chunk = new Uint8Array(await file.slice(start, end).arrayBuffer());
    const frame = await aes256GcmSeal(key, chunk, utf8.encode(fileAad(cid, id, index, chunks)));
    parts.push(frame);
  }

  const blob = new Blob(parts, { type: "application/octet-stream" });
  return {
    blob,
    keyBytes,
    chunks,
    chunkSize: ATTACHMENT_CHUNK_SIZE,
    cipherSize: blob.size,
  };
}

function manifestItem(index, id, record) {
  return {
    i: index,
    id,
    k: toB64(record.keyBytes),
    n: clampText(record.name, MAX_NAME_CHARS),
    t: clampText(record.mime || "application/octet-stream", MAX_MIME_CHARS),
    z: record.size,
    c: record.chunks,
    s: record.chunkSize,
  };
}

/* -------------------------------------------------------------------------- */
/* Upload registry + decrypted object-URL cache                                */
/* -------------------------------------------------------------------------- */

/** local/blob URL or CDN URL → { id, keyBytes, name, mime, size, chunks, ... } */
const uploads = new Map();

/** URL → { status:'ready', blobUrl, meta } | { status:'loading', promise } */
const decrypted = new Map();
const MAX_CACHED_FILES = 60;

function cacheReady(url, blobUrl, meta) {
  decrypted.set(url, { status: "ready", blobUrl, meta });
  if (decrypted.size > MAX_CACHED_FILES) {
    const oldest = decrypted.keys().next().value;
    if (oldest && oldest !== url) {
      const entry = decrypted.get(oldest);
      if (entry?.blobUrl?.startsWith("blob:")) {
        try { URL.revokeObjectURL(entry.blobUrl); } catch { /* ignore */ }
      }
      decrypted.delete(oldest);
    }
  }
}

export function rememberUpload({ localUrl, cdnUrl, uploadPromise, localBlobUrl, meta }) {
  const record = { ...meta, localUrl, cdnUrl: cdnUrl ?? null, uploadPromise, localBlobUrl };
  uploads.set(localUrl, record);
  if (cdnUrl) uploads.set(cdnUrl, record);
  cacheReady(localUrl, localBlobUrl, { ...meta, u: localUrl });
  if (cdnUrl) cacheReady(cdnUrl, localBlobUrl, { ...meta, u: cdnUrl });
  return record;
}

export function getUploadByUrl(url) {
  return uploads.get(url) ?? null;
}

export function markUploadCdnUrl(record, cdnUrl) {
  if (!record || !cdnUrl) return;
  record.cdnUrl = cdnUrl;
  uploads.set(cdnUrl, record);
  if (record.localBlobUrl) {
    cacheReady(cdnUrl, record.localBlobUrl, { ...record.meta ?? {}, ...record, u: cdnUrl });
  }
}

/** Turn composer attachments into encrypted, server-safe payload + manifest. */
export async function prepareAttachmentsForSend(attachments) {
  if (!Array.isArray(attachments) || attachments.length === 0) {
    return { items: [], sanitized: [], manifestText: "" };
  }
  if (attachments.length > MAX_ATTACHMENTS_PER_MESSAGE) {
    throw new Error(`You can attach up to ${MAX_ATTACHMENTS_PER_MESSAGE} files per message.`);
  }

  const items = [];
  const sanitized = [];

  for (let index = 0; index < attachments.length; index += 1) {
    const attachment = attachments[index];
    const localUrl = attachment?.asset_url || attachment?.image_url;
    const record = localUrl ? uploads.get(localUrl) : null;
    if (!record) {
      // A file that this module did not encrypt must never reach Stream.
      throw new Error("E2EE: attachment was not encrypted. Remove it and upload again.");
    }
    const cdnUrl = record.cdnUrl ?? (await record.uploadPromise);
    if (!cdnUrl) throw new Error("E2EE: attachment upload failed.");
    markUploadCdnUrl(record, cdnUrl);

    items.push(manifestItem(index, record.id, record));
    sanitized.push({
      type: "file",
      asset_url: cdnUrl,
      title: `Encrypted attachment ${index + 1}`,
      mime_type: "application/octet-stream",
      file_size: record.cipherSize,
    });
  }

  return { items, sanitized, manifestText: JSON.stringify(items) };
}

function sanitizeManifest(items) {
  if (!Array.isArray(items)) return [];
  return items
    .filter((item) => item && typeof item === "object")
    .slice(0, MAX_ATTACHMENTS_PER_MESSAGE)
    .map((item, index) => ({
      i: Number.isInteger(item.i) ? item.i : index,
      id: clampText(item.id, 32),
      k: String(item.k ?? ""),
      n: clampText(item.n, MAX_NAME_CHARS),
      t: clampText(item.t, MAX_MIME_CHARS),
      z: Number.isFinite(item.z) ? item.z : 0,
      c: Number.isInteger(item.c) ? item.c : 1,
      s: Number.isInteger(item.s) ? item.s : ATTACHMENT_CHUNK_SIZE,
    }))
    .filter((item) => item.id && item.k && item.n && item.c > 0 && item.z >= 0);
}

/** Attach decrypted manifest metadata to the opaque server attachments. */
export function applyAttachmentManifest(message, rawItems, cid) {
  const items = sanitizeManifest(rawItems);
  if (!message || items.length === 0) return;
  const list = Array.isArray(message.attachments) ? message.attachments : [];
  for (const item of items) {
    const attachment = list[item.i];
    if (!attachment) continue;
    const url = attachment.asset_url || attachment.image_url;
    if (!url) continue;
    attachment.__sm1 = { ...item, u: url, cid };
  }
  try {
    Object.defineProperty(message, "__sm1Att", {
      value: items,
      configurable: true,
      enumerable: false,
      writable: true,
    });
  } catch { /* ignore */ }
}

/** Re-create server-safe attachments when editing an encrypted message. */
export function sanitizeAttachmentList(attachments, items) {
  if (!Array.isArray(attachments)) return [];
  const list = sanitizeManifest(items);
  return attachments.map((attachment, index) => {
    const url = attachment?.asset_url || attachment?.image_url;
    const meta = list.find((item) => item.i === index);
    if (!url) return null;
    return {
      type: "file",
      asset_url: url,
      title: `Encrypted attachment ${index + 1}`,
      mime_type: "application/octet-stream",
      ...(meta ? { file_size: attachment?.file_size ?? 0 } : {}),
    };
  }).filter(Boolean);
}

/* -------------------------------------------------------------------------- */
/* Download + decrypt                                                          */
/* -------------------------------------------------------------------------- */

function expectedFrameLength(plainLength) {
  return 1 + 12 + plainLength + 16;
}

export async function decryptAttachment(meta) {
  const url = meta?.u;
  if (!url) throw new Error("Attachment URL missing");
  const chunks = Number(meta.c);
  const chunkSize = Number(meta.s);
  const size = Number(meta.z);
  if (
    !Number.isInteger(chunks) ||
    chunks < 1 ||
    chunks > 256 ||
    !Number.isInteger(chunkSize) ||
    chunkSize < 16 * 1024 ||
    chunkSize > 8 * 1024 * 1024 ||
    !Number.isFinite(size) ||
    size < 0 ||
    size > MAX_ATTACHMENT_BYTES
  ) {
    throw new Error("Invalid attachment metadata");
  }

  const response = await fetch(url, { mode: "cors", credentials: "omit" });
  if (!response.ok) throw new Error(`Attachment download failed (${response.status})`);
  const encrypted = new Uint8Array(await response.arrayBuffer());

  const keyBytes = fromB64(meta.k);
  if (keyBytes.length !== 32) throw new Error("Invalid attachment key");
  const key = await importAesKey(keyBytes);
  const parts = [];
  let offset = 0;

  for (let index = 0; index < chunks; index += 1) {
    const plainLength =
      index === chunks - 1 ? size - (chunks - 1) * chunkSize : chunkSize;
    if (plainLength < 0 || plainLength > chunkSize) throw new Error("Invalid attachment size");
    const frameLength = expectedFrameLength(plainLength);
    if (offset + frameLength > encrypted.length) throw new Error("Truncated attachment");
    const frame = encrypted.subarray(offset, offset + frameLength);
    const plain = await aes256GcmOpen(
      key,
      frame,
      utf8.encode(fileAad(meta.cid, meta.id, index, chunks))
    );
    parts.push(plain);
    offset += frameLength;
  }
  if (offset !== encrypted.length) throw new Error("Unexpected attachment data");

  return new Blob(parts, { type: meta.t || "application/octet-stream" });
}

/**
 * Return a ready-to-render blob URL, decrypting at most once per attachment.
 * The URL is only produced after AES-GCM authentication succeeds.
 */
export function ensureAttachmentDecrypted(meta) {
  const url = meta?.u;
  if (!url) return Promise.reject(new Error("Attachment URL missing"));
  const cached = decrypted.get(url);
  if (cached?.status === "ready") return Promise.resolve(cached.blobUrl);
  if (cached?.status === "loading") return cached.promise;

  const promise = decryptAttachment(meta)
    .then((blob) => {
      const blobUrl = URL.createObjectURL(blob);
      cacheReady(url, blobUrl, meta);
      return blobUrl;
    })
    .catch((error) => {
      decrypted.delete(url);
      throw error;
    });

  decrypted.set(url, { status: "loading", promise });
  return promise;
}

export function peekDecrypted(url) {
  const cached = decrypted.get(url);
  return cached?.status === "ready" ? cached.blobUrl : null;
}

export const attachmentDebug = { uploads, decrypted };
