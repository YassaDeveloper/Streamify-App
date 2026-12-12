/**
 * ============================================================================
 *  Streamify — Messaging E2EE Protocol "SM-1" (Browser implementation)
 * ============================================================================
 *  Every chat text is protected end-to-end between devices:
 *
 *   Key material
 *     • Per-user identity (client-generated, vault.js):
 *         RSA-OAEP-3072 + RSA-PSS-3072 — private halves never leave the device
 *         except when password-sealed (AES-256-GCM/PBKDF2-600k) as a backup.
 *     • Per-channel Conversation Key (CK): 32 random bytes, wrapped under each
 *         member's RSA-OAEP public key and exchanged INSIDE the channel
 *         ("key slide"). The server only ever sees wrapped key bits.
 *
 *   Envelope (replaces message.text; prefix "⟦SM1⟧"):
 *     {"kid","s","iv","ct","sig"}
 *     AAD = "SM-1|<channelCid>|<senderId>|<kid>"
 *     ct  = AES-256-GCM(CK, utf8(plaintext), AAD)  (frame: 1B ver‖12B IV‖ct‖tag)
 *     sig = RSA-PSS-SHA384/48( utf8(AAD) ‖ IV ‖ ct‖tag )
 *
 *   plaintext = user text, or control payloads:
 *     {"__smks":{"kid","keys":{memberId: b64(RSA-OAEP(CK))}}}  keyslide
 *     {"__smmk":{"calls":{callId: b64(key)}}}                  media session keys
 *     {"__smmp":{"root","i","n","t"}}                          multipart segment
 *
 *  Ingress funnels (verified against stream-chat v8.60 internals):
 *     REST watch/query  → StreamChat#post / StreamChat#get  [decoded in place]
 *     Websocket + poll  → StreamChat#dispatchEvent          [serialized]
 *     Thread replies    → StreamChat#get (messages batch)   [decoded in place]
 *     State backstop    → ChannelState#addMessageSorted     [skips control]
 *     Outgoing texts    → sendMessage / client.updateMessage (encrypt)
 *  Control envelopes are consumed and never render; user texts decrypt BEFORE
 *  stream-chat's synchronous `_initializeState` hydrates React state, so no
 *  ciphertext ever flashes and no async hydration race exists.
 * ============================================================================
 */

import { axiosInstance } from "../axios.js";
import {
  aes256GcmSeal,
  aes256GcmOpen,
  rsaOaepWrap,
  rsaOaepUnwrap,
  rsaPssSign,
  rsaPssVerify,
  importPublicSpki,
  randomBytes32,
  toB64,
  fromB64,
  utf8,
} from "./core.js";
import {
  getIdentity,
  getMyId,
  isIdentityUnlocked,
  subscribe as subscribeVault,
} from "./vault.js";
import {
  applyAttachmentManifest,
  encryptAttachment,
  prepareAttachmentsForSend,
  rememberUpload,
  sanitizeAttachmentList,
} from "./attachments.js";

/* local byte helpers ---------------------------------------------------- */

const cat = (...arrays) => {
  const views = arrays.map((a) => (a instanceof Uint8Array ? a : new Uint8Array(a)));
  const total = views.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const view of views) {
    out.set(view, offset);
    offset += view.length;
  }
  return out;
};

const randomHex = (chars) =>
  Array.from(randomBytes32(Math.ceil(chars / 2)))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
    .slice(0, chars);

/* -------------------------------------------------------------------------- */
/* Protocol constants                                                          */
/* -------------------------------------------------------------------------- */

export const SM1_PREFIX = "\u27E6SM1\u27E7"; // ⟦SM1⟧
export const SM1_CONTROL_PREFIX = "\u27E6SM1K\u27E7"; // ⟦SM1K⟧ signed control
const ZERO_WIDTH = "\u200B";
const AAD_TAG = "SM-1";
const CONTROL_TAG = "SM-1K";
const MAX_PLAINTEXT_BYTES = 3000; // envelope must stay under Stream's 5000-char cap
const PUBKEY_TTL = 10 * 60 * 1000;
const CHANNEL_STORAGE_PREFIX = "sm1.channelkeys.v1";
const LOCKED_TEXT = "\u{1F510} Encrypted message\u200E";

const isEnvelope = (text) =>
  typeof text === "string" && text.startsWith(SM1_PREFIX);

const isKeyslideControl = (text) =>
  typeof text === "string" && text.startsWith(SM1_CONTROL_PREFIX);

const parseEnvelope = (text) => {
  try {
    const obj = JSON.parse(text.slice(SM1_PREFIX.length));
    if (
      obj &&
      typeof obj === "object" &&
      typeof obj.kid === "string" &&
      typeof obj.s === "string" &&
      typeof obj.iv === "string" &&
      typeof obj.ct === "string" &&
      typeof obj.sig === "string"
    ) {
      return obj;
    }
  } catch { /* fallthrough */ }
  return null;
};

const parseControl = (text) => {
  try {
    const obj = JSON.parse(text.slice(SM1_CONTROL_PREFIX.length));
    if (
      obj &&
      typeof obj === "object" &&
      obj.v === 1 &&
      obj.ctl === "keyslide" &&
      typeof obj.cid === "string" &&
      typeof obj.s === "string" &&
      typeof obj.kid === "string" &&
      typeof obj.sig === "string" &&
      obj.keys &&
      typeof obj.keys === "object" &&
      !Array.isArray(obj.keys)
    ) {
      return obj;
    }
  } catch { /* fallthrough */ }
  return null;
};

/* -------------------------------------------------------------------------- */
/* Per-channel state + caches                                                  */
/* -------------------------------------------------------------------------- */

const channels = new Map(); // cid → { current: kid|null, keys: Map<kid, Uint8Array> , rotating }
const pubKeys = new Map(); // userId → { oaepPublic, pssPublic, fingerprint, ok, fetchedAt }
const installed = new WeakSet(); // StreamChat clients already patched
const plaintextCache = new Map(); // `${cid}|${messageId}` → { envelope, text, attachments }
const MAX_PLAINTEXT_CACHE = 600;

const cacheKeyFor = (cid, messageId) => `${cid}|${messageId}`;

function rememberPlaintext(cid, message, envelopeText, text, attachments) {
  if (!message?.id || !cid) return;
  const key = cacheKeyFor(cid, message.id);
  plaintextCache.delete(key);
  plaintextCache.set(key, {
    envelope: envelopeText,
    text,
    attachments: attachments ?? null,
    at: Date.now(),
  });
  if (plaintextCache.size > MAX_PLAINTEXT_CACHE) {
    const oldest = plaintextCache.keys().next().value;
    plaintextCache.delete(oldest);
  }
}

function cachedPlaintext(cid, message) {
  if (!message?.id || !message?.text) return null;
  const entry = plaintextCache.get(cacheKeyFor(cid, message.id));
  if (!entry) return null;
  if (entry.envelope !== message.text) return null; // edited message → decrypt anew
  return entry;
}

const channelRecord = (cid) => {
  if (!channels.has(cid)) {
    channels.set(cid, {
      current: null,
      keys: new Map(),
      gen: 0,
      maxGen: 0,
      rotating: null,
    });
  }
  return channels.get(cid);
};

/* -------------------------------------------------------------------------- */
/* Tab-scoped channel-key persistence (survives refresh, never cross-account)  */
/* -------------------------------------------------------------------------- */

let channelsOwner = null;

function channelStorageKey(myId) {
  return `${CHANNEL_STORAGE_PREFIX}:${myId}`;
}

function clearChannelState() {
  channels.clear();
  memberFingerprints.clear();
  plaintextCache.clear();
  for (const timer of rotationTimers.values()) clearTimeout(timer);
  rotationTimers.clear();
  partCache.clear();
  channelsOwner = null;
}

function persistChannelKeys() {
  const myId = getMyId();
  if (!myId) return;
  try {
    const serialized = {};
    for (const [cid, record] of channels) {
      if (!record.current || !record.keys.has(record.current)) continue;
      serialized[cid] = {
        current: record.current,
        gen: Number.isInteger(record.gen) ? record.gen : 0,
        maxGen: Number.isInteger(record.maxGen) ? record.maxGen : 0,
        keys: [...record.keys.entries()].map(([kid, ck]) => [kid, toB64(ck)]),
      };
    }
    sessionStorage.setItem(channelStorageKey(myId), JSON.stringify(serialized));
  } catch { /* storage can be unavailable in private mode */ }
}

function restoreChannelKeys(myId) {
  if (!myId) return;
  if (channelsOwner !== myId) {
    // Never reuse another account's conversation keys in the same tab.
    channels.clear();
    memberFingerprints.clear();
    plaintextCache.clear();
    for (const timer of rotationTimers.values()) clearTimeout(timer);
    rotationTimers.clear();
    partCache.clear();
    channelsOwner = myId;
  }
  let parsed;
  try {
    parsed = JSON.parse(sessionStorage.getItem(channelStorageKey(myId)) ?? "{}");
  } catch {
    return;
  }
  if (!parsed || typeof parsed !== "object") return;
  for (const [cid, saved] of Object.entries(parsed)) {
    if (!cid || !saved?.current || !Array.isArray(saved.keys)) continue;
    const record = channelRecord(cid);
    if (record.current) continue;
    for (const entry of saved.keys) {
      if (!Array.isArray(entry) || typeof entry[0] !== "string" || typeof entry[1] !== "string") {
        continue;
      }
      try {
        const key = fromB64(entry[1]);
        if (key.length === 32) record.keys.set(entry[0], key);
      } catch { /* skip corrupt entry */ }
    }
    if (record.keys.has(saved.current)) {
      record.current = saved.current;
      record.gen = Number.isInteger(saved.gen) ? saved.gen : 0;
      record.maxGen = Number.isInteger(saved.maxGen) ? saved.maxGen : record.gen;
    }
  }
}

const aadFor = (cid, senderId, kid) => `${AAD_TAG}|${cid}|${senderId}|${kid}`;

/* membership change tracking (rotation) */
const memberFingerprints = new Map(); // cid → fingerprint
const rotationTimers = new Map(); // cid → timeout id

/* -------------------------------------------------------------------------- */
/* Foreign public key cache                                                    */
/* -------------------------------------------------------------------------- */

export async function fetchPublicKeysFor(userId) {
  if (!userId) return { ok: false };
  const cached = pubKeys.get(userId);
  if (cached?.ok && Date.now() - cached.fetchedAt < PUBKEY_TTL) return cached;
  try {
    const { data } = await axiosInstance.get(`/users/${userId}/public-keys`);
    const j = data?.publicKeys;
    const record = {
      oaepPublic: j?.rsaEncPub ? await importPublicSpki(j.rsaEncPub, "oaep") : null,
      pssPublic: j?.rsaSigPub ? await importPublicSpki(j.rsaSigPub, "pss") : null,
      fingerprint: j?.fingerprint || "",
      fetchedAt: Date.now(),
      ok: Boolean(j?.rsaEncPub && j?.rsaSigPub),
    };
    pubKeys.set(userId, record);
    return record;
  } catch {
    const record = { oaepPublic: null, pssPublic: null, fingerprint: "", fetchedAt: Date.now(), ok: false };
    pubKeys.set(userId, record);
    return record;
  }
}

/* -------------------------------------------------------------------------- */
/* Envelope build (send side)                                                  */
/* -------------------------------------------------------------------------- */

export async function buildEnvelopeText(cid, senderId, plaintextString, kidOverride = null) {
  const keys = getIdentity();
  if (!keys) throw new Error("E2EE identity is not unlocked");
  if (!senderId) throw new Error("Sender identity missing");

  const record = channelRecord(cid);
  const kid = kidOverride ?? record.current;
  if (!kid || !record.keys.has(kid)) {
    throw new Error("Channel conversation key is not provisioned yet");
  }
  const ck = record.keys.get(kid);
  const aadBuf = utf8.encode(aadFor(cid, senderId, kid));
  const iv = randomBytes32(12);
  const frame = await aes256GcmSeal(ck, utf8.encode(plaintextString), aadBuf);
  const signature = await rsaPssSign(keys.pssPrivate, cat(aadBuf, iv, frame));
  return (
    SM1_PREFIX +
    JSON.stringify({
      kid,
      s: senderId,
      iv: toB64(iv),
      ct: toB64(frame),
      sig: toB64(signature),
    })
  );
}

/**
 * KeySlide control message.
 *
 * The per-member key wraps are already RSA-OAEP protected, so the outer frame
 * does not need a conversation key. That is what lets a brand-new member and
 * an existing member adopt the same rotated key without a chicken-and-egg
 * "encrypted with the key it is distributing" deadlock.
 */
async function buildKeyslideControl(cid, { kid, gen, keys }) {
  const identity = getIdentity();
  const myId = getMyId();
  if (!identity?.pssPrivate || !myId) throw new Error("E2EE identity is not unlocked");

  const body = { v: 1, ctl: "keyslide", cid, s: myId, kid, gen, keys, ts: Date.now() };
  const signature = await rsaPssSign(
    identity.pssPrivate,
    utf8.encode(`${CONTROL_TAG}|${JSON.stringify(body)}`)
  );
  return SM1_CONTROL_PREFIX + JSON.stringify({ ...body, sig: toB64(signature) });
}

/** Verify a signed KeySlide control and adopt it if it wraps a key for me. */
async function openKeyslideControl(cid, controlText) {
  const parsed = parseControl(controlText);
  if (!parsed || parsed.cid !== cid) return { ok: false, reason: "malformed-control" };
  if (!Number.isInteger(parsed.gen) || parsed.gen < 0) {
    return { ok: false, reason: "bad-generation" };
  }

  const { sig, ...body } = parsed;
  let verifier = null;
  try {
    if (body.s === getMyId()) verifier = getIdentity()?.pssPublic ?? null;
    if (!verifier) verifier = (await fetchPublicKeysFor(body.s)).pssPublic;
  } catch { /* verified below */ }

  const signatureOk =
    Boolean(verifier) &&
    (await rsaPssVerify(
      verifier,
      fromB64(sig),
      utf8.encode(`${CONTROL_TAG}|${JSON.stringify(body)}`)
    ));
  if (!signatureOk) return { ok: false, reason: "bad-control-signature" };

  const adopted = await adoptKeyslide(
    cid,
    { kid: body.kid, keys: body.keys },
    { gen: body.gen, sender: body.s }
  );
  return { ok: true, adopted, ...body };
}

/* -------------------------------------------------------------------------- */
/* Envelope open (receive side)                                                */
/* -------------------------------------------------------------------------- */

/**
 * Open a single envelope-text. Returns one of:
 *   { ok:'text', text }                       user text
 *   { ok:'multipart', root,i,n,t,senderId }   multipart segment
 *   { ok:'control', kind:'keyslide'|'mediakeys', payload, adopted? }
 *   { ok:'bad', reason }                      locked
 */
export async function openEnvelope(cid, envelopeText) {
  const envelope = parseEnvelope(envelopeText);
  if (!envelope) return { ok: "bad", reason: "malformed" };

  const record = channelRecord(cid);
  const myId = getMyId();
  const senderId = envelope.s;

  const ck = record.keys.get(envelope.kid);
  if (!ck && senderId === myId) {
    return { ok: "bad", reason: "missing-own-key" };
  }

  const aadBuf = utf8.encode(aadFor(cid, senderId, envelope.kid));
  const iv = fromB64(envelope.iv);
  const frame = fromB64(envelope.ct);
  const signature = fromB64(envelope.sig);

  const identity = getIdentity();
  let senderKeys = null;
  try {
    senderKeys = await fetchPublicKeysFor(senderId);
  } catch { /* locked below */ }
  const verifier = senderId === myId ? identity?.pssPublic : senderKeys?.pssPublic;
  const signatureOk =
    Boolean(verifier) && (await rsaPssVerify(verifier, signature, cat(aadBuf, iv, frame)));
  if (!signatureOk) return { ok: "bad", reason: "bad-signature" };

  if (!ck) return { ok: "bad", reason: "missing-key", senderId, kid: envelope.kid };

  let plain;
  try {
    plain = await aes256GcmOpen(ck, frame, aadBuf);
  } catch {
    return { ok: "bad", reason: "decrypt-failed" };
  }

  const payloadText = utf8.decode(plain);
  if (payloadText.startsWith("{") && payloadText.indexOf("__sm") !== -1) {
    try {
      const payload = JSON.parse(payloadText);
      if (payload?.__smatt) {
        return {
          ok: "text",
          text: typeof payload.t === "string" ? payload.t : "",
          attachments: payload.__smatt,
        };
      }
      if (payload?.__smks) {
        const adopted = await adoptKeyslide(cid, payload.__smks);
        return { ok: "control", kind: "keyslide", payload: payload.__smks, adopted };
      }
      if (payload?.__smmk) {
        return { ok: "control", kind: "mediakeys", payload: payload.__smmk };
      }
      if (payload?.__smmp) {
        return { ok: "multipart", senderId, ...payload.__smmp };
      }
    } catch {
      return { ok: "bad", reason: "bad-control" };
    }
  }

  return { ok: "text", text: payloadText };
}

/* -------------------------------------------------------------------------- */
/* KeySlide protocol                                                           */
/* -------------------------------------------------------------------------- */

/** Store the CK if the slide wraps a key FOR ME. Returns 'yes'|'no'. */
async function adoptKeyslide(cid, payload, meta = {}) {
  const record = channelRecord(cid);
  const myId = getMyId();
  if (!payload || typeof payload.kid !== "string" || !payload.keys) return "no";

  const hasGen = Number.isInteger(meta.gen);
  const slideGen = hasGen ? meta.gen : (record.gen ?? 0);

  // Track the highest generation ever observed, even when this device cannot
  // unwrap that particular key. A member added before they published keys
  // would otherwise mint a *same-generation* key and split the channel.
  if (hasGen) record.maxGen = Math.max(record.maxGen ?? 0, slideGen);

  const applyGeneration = () => {
    if (!record.current) {
      record.current = payload.kid;
      if (hasGen) record.gen = Math.max(record.gen ?? 0, slideGen);
      return;
    }
    if (hasGen && slideGen > (record.gen ?? 0)) {
      record.gen = slideGen;
      record.current = payload.kid;
      return;
    }
    // Same generation: deterministic tie-break so two concurrent creators
    // converge on the same current key instead of splitting the channel.
    if (hasGen && slideGen === (record.gen ?? 0) && payload.kid > record.current) {
      record.current = payload.kid;
      return;
    }
    if (!hasGen && (record.gen ?? 0) === 0 && payload.kid > record.current) {
      record.current = payload.kid;
    }
  };

  if (record.keys.has(payload.kid)) {
    applyGeneration();
    persistChannelKeys();
    return "yes";
  }

  const myWrap = payload.keys[myId];
  if (!myWrap) return "no";

  const identity = getIdentity();
  if (!identity?.oaepPrivate) return "no";
  try {
    const ck = await rsaOaepUnwrap(identity.oaepPrivate, fromB64(myWrap));
    if (!ck || ck.length !== 32) return "no";
    record.keys.set(payload.kid, new Uint8Array(ck));
    applyGeneration();
    persistChannelKeys();
    return "yes";
  } catch {
    return "no";
  }
}

/** Wrap the CK for every member that has published keys (including me). */
async function wrapForMembers(cidChannelIgnored, ck, memberIds) {
  const wrapped = {};
  const myId = getMyId();
  await Promise.all(
    (memberIds ?? []).map(async (memberId) => {
      try {
        const pub =
          memberId === myId
            ? getIdentity()?.oaepPublic
            : (await fetchPublicKeysFor(memberId)).oaepPublic;
        if (!pub) return;
        wrapped[memberId] = toB64(await rsaOaepWrap(pub, ck));
      } catch {
        /* members without published keys are skipped */
      }
    })
  );
  return wrapped;
}

/* -------------------------------------------------------------------------- */
/* Ingress decoding — messages are decrypted BEFORE stream-chat hydrates state */
/* -------------------------------------------------------------------------- */

/** Shared decode step for a raw message object from any funnel. */
async function decodeRawMessage(message, cid) {
  const text = message?.text;
  if (typeof text !== "string") return null;

  if (isKeyslideControl(text)) {
    // Control traffic is never user-visible, whether or not it adopted here.
    await openKeyslideControl(cid, text).catch(() => null);
    return { consume: true };
  }

  if (!isEnvelope(text)) return null;
  const result = await openEnvelope(cid, text);
  switch (result?.ok) {
    case "text": {
      const attachments = result.attachments ?? null;
      rememberPlaintext(cid, message, text, result.text, attachments);
      return { replace: { text: result.text }, attachments };
    }
    case "control": {
      if (result.kind === "mediakeys") {
        try {
          ingestMediaKeys(result.payload);
        } catch { /* ignore */ }
      }
      return { consume: true };
    }
    case "multipart":
      return await ingestMultipart(result, cid, message);
    case "bad":
    default:
      return { replace: { text: LOCKED_TEXT } };
  }
}

/** Decode quoted replies too — their text is stored server-side as an envelope. */
async function decodeNestedQuotes(message, cid, depth = 0) {
  if (!message || depth > 2) return;
  const quoted = message.quoted_message;
  if (quoted && (isEnvelope(quoted.text) || isKeyslideControl(quoted.text))) {
    const quotedCid = quoted.cid || cid;
    const outcome = await decodeRawMessage(quoted, quotedCid);
    if (outcome?.consume) {
      quoted.text = ZERO_WIDTH;
    } else if (outcome?.replace) {
      Object.assign(quoted, outcome.replace);
      if (outcome.attachments) {
        applyAttachmentManifest(quoted, outcome.attachments, quotedCid);
      }
    }
  }
  await decodeNestedQuotes(quoted, cid, depth + 1);
}

/** Decode a list of messages in place, dropping consumed control traffic. */
async function decodeMessageBatch(messages, fallbackCid) {
  const kept = [];
  transportBatchDepth += 1;
  try {
    for (const message of messages) {
      if (!message) {
        kept.push(message);
        continue;
      }
      if (isEnvelope(message.text) || isKeyslideControl(message.text)) {
        const outcome = await decodeRawMessage(message, message.cid || fallbackCid);
        if (outcome?.consume) continue;
        if (outcome?.replace) Object.assign(message, outcome.replace);
        if (outcome?.attachments) {
          applyAttachmentManifest(message, outcome.attachments, message.cid || fallbackCid);
        }
      }
      await decodeNestedQuotes(message, message.cid || fallbackCid);
      kept.push(message);
    }
  } finally {
    transportBatchDepth -= 1;
  }
  return kept;
}

/* -------------------------------------------------------------------------- */
/* Engine installation — patches the stream-chat funnel seams ONCE per client  */
/* -------------------------------------------------------------------------- */

export function installMessagingCrypto(client) {
  if (!client || installed.has(client)) return;
  installed.add(client);
  activeClient = client;
  restoreChannelKeys(getMyId());

  /**
   * REST ingress: decrypt query/watch/thread responses before stream-chat's
   * synchronous `_initializeState` consumes them. This keeps history plaintext
   * by the time React sees it and avoids async state hydration races.
   */
  const decodeTransportResponse = async (response) => {
    try {
      const responseCid = response?.channel?.cid;
      if (Array.isArray(response?.messages)) {
        response.messages = await decodeMessageBatch(response.messages, responseCid);
      }
      if (Array.isArray(response?.channels)) {
        for (const entry of response.channels) {
          const cid = entry?.channel?.cid;
          if (Array.isArray(entry?.messages)) {
            entry.messages = await decodeMessageBatch(entry.messages, cid);
          }
        }
      }
      // Sent/edited message echoes (POST .../message, PUT message) are hydrated
      // by SDK callers before the websocket event arrives; decode them too.
      const echo = response?.message;
      if (echo && (isEnvelope(echo.text) || isKeyslideControl(echo.text))) {
        const outcome = await decodeRawMessage(echo, echo.cid || responseCid);
        if (outcome?.replace) Object.assign(echo, outcome.replace);
        else if (outcome?.consume) echo.text = ZERO_WIDTH;
        if (outcome?.attachments) {
          applyAttachmentManifest(echo, outcome.attachments, echo.cid || responseCid);
        }
      }
      if (echo) await decodeNestedQuotes(echo, echo.cid || responseCid);
    } catch { /* never break the transport pipeline */ }
    return response;
  };

  const originalPost = client.post.bind(client);
  client.post = async function sm1PatchedPost(...args) {
    return decodeTransportResponse(await originalPost(...args));
  };

  const originalGet = client.get.bind(client);
  client.get = async function sm1PatchedGet(...args) {
    return decodeTransportResponse(await originalGet(...args));
  };

  /* ------------------------ StreamChat#dispatchEvent ---------------------- */
  // v8.60 receives websocket payloads in `handleEvent({data})`, which parses
  // and immediately calls `dispatchEvent`. `dispatchEvent` is also the funnel
  // for polled events, so this is the only seam that sees every message event.
  const originalDispatchEvent = client.dispatchEvent.bind(client);
  let eventChain = Promise.resolve();
  client.dispatchEvent = function sm1PatchedDispatchEvent(event) {
    const message = event?.message;
    const text = message?.text;
    const encryptedMessage = Boolean(message && (isEnvelope(text) || isKeyslideControl(text)));
    const quoted = message?.quoted_message;
    const encryptedQuote = Boolean(
      quoted && (isEnvelope(quoted.text) || isKeyslideControl(quoted.text))
    );

    if (!encryptedMessage && !encryptedQuote) {
      return originalDispatchEvent(event);
    }

    const cid = event?.cid || message?.cid;

    // Reactions (reaction.new / reaction.deleted / …) carry the FULL raw
    // server message, whose text is still the ciphertext envelope. They used
    // to overwrite the already-decrypted bubble with ⟦SM1⟧… — reuse the known
    // plaintext synchronously so reactions never flash or persist ciphertext.
    const known = encryptedMessage ? cachedPlaintext(cid, message) : null;
    if (known) {
      const nextMessage = { ...message, text: known.text };
      if (known.attachments) {
        applyAttachmentManifest(nextMessage, known.attachments, cid);
      }
      return originalDispatchEvent({ ...event, message: nextMessage });
    }

    // Serialize encrypted events so a keyslide is always adopted before the
    // messages that depend on its key, even when the websocket bursts them.
    const decryptAndDispatch = async () => {
      let next = event;
      try {
        if (encryptedMessage) {
          const outcome = await decodeRawMessage(message, cid);
          if (outcome?.replace) {
            next = { ...event, message: { ...message, ...outcome.replace } };
            if (outcome.attachments) {
              applyAttachmentManifest(next.message, outcome.attachments, cid);
            }
          } else if (outcome?.consume) {
            // Keyslides/media-key controls are silent protocol traffic; they
            // must never reach the timeline, unread counters, or notifications.
            return;
          }
        }
        if (next.message) await decodeNestedQuotes(next.message, cid);
      } catch { /* never break the websocket pipeline */ }
      return originalDispatchEvent(next);
    };

    const result = eventChain.then(decryptAndDispatch, decryptAndDispatch);
    eventChain = result.catch(() => {});
    return result;
  };

  /* ---------------- State backstop (skip consumed messages) -------------- */
  try {
    const bootstrapChannel = client.channel("messaging", `sm-bootstrap-${randomHex(8)}`);
    const stateProto = bootstrapChannel?.state?.constructor?.prototype;
    if (stateProto && !stateProto.__sm1Patched) {
      stateProto.__sm1Patched = true;
      const originalAddSorted = stateProto.addMessageSorted;
      stateProto.addMessageSorted = function sm1PatchedAddSorted(msg, ...rest) {
        if (msg && (msg.text === ZERO_WIDTH || isKeyslideControl(msg.text))) {
          return { messageSet: null }; // control traffic — never enter timeline
        }
        if (msg && isEnvelope(msg.text)) {
          // Un-funnelled envelope (defensive): lock it visually, no async hacks.
          try {
            Object.defineProperty(msg, "__sm1Envelope", {
              value: msg.text,
              configurable: true,
              enumerable: false,
              writable: true,
            });
          } catch { /* ignore */ }
          msg.text = LOCKED_TEXT;
        }
        return originalAddSorted.call(this, msg, ...rest);
      };
    }
    void bootstrapChannel;
  } catch { /* prototype patching is best-effort */ }

  /* ------------- Channel instance patching (query + send + events) -------- */
  const perChanel = (channel) => {
    if (!channel || channel.__sm1Enabled) return channel;
    channel.__sm1Enabled = true;
    const cid = channel.cid;

    /* Outgoing: encrypt text */
    const originalSendMessage = channel.sendMessage.bind(channel);
    channel.__sm1RawSend = originalSendMessage;

    /* Outgoing files/images: encrypt locally, upload only ciphertext. */
    const originalSendFile =
      typeof channel.sendFile === "function" ? channel.sendFile.bind(channel) : null;
    const originalSendImage =
      typeof channel.sendImage === "function" ? channel.sendImage.bind(channel) : null;

    const startEncryptedUpload = async (file, isImage) => {
      const id = randomHex(16);
      const encrypted = await encryptAttachment(file, { cid, id });
      const cipherFile = new File([encrypted.blob], `${id}.sm1f`, {
        type: "application/octet-stream",
      });
      const uploadFn = originalSendFile ?? originalSendImage;
      if (!uploadFn) throw new Error("E2EE: this client cannot upload files");
      const uploadPromise = (async () => {
        const response = await uploadFn(
          cipherFile,
          `${id}.sm1f`,
          "application/octet-stream"
        );
        const url = response?.file;
        if (!url) throw new Error("E2EE: encrypted upload returned no URL");
        return url;
      })();
      uploadPromise.catch(() => { /* surfaced when the message is sent */ });

      const localUrl = URL.createObjectURL(file);
      rememberUpload({
        localUrl,
        uploadPromise,
        localBlobUrl: localUrl,
        meta: {
          id,
          cid,
          keyBytes: encrypted.keyBytes,
          name: String(file.name || (isImage ? "image" : "file")),
          mime: file.type || "application/octet-stream",
          size: file.size,
          chunks: encrypted.chunks,
          chunkSize: encrypted.chunkSize,
          cipherSize: encrypted.cipherSize,
        },
      });
      return { file: localUrl };
    };

    channel.sendFile = async function sm1EncryptedSendFile(file) {
      return startEncryptedUpload(file, false);
    };
    channel.sendImage = async function sm1EncryptedSendImage(file) {
      return startEncryptedUpload(file, true);
    };
    channel.sendMessage = async function sm1PatchedSendMessage(payload, options) {
      // Fail closed: never silently downgrade an E2EE conversation to plaintext.
      if (!isIdentityUnlocked()) {
        throw new Error("E2EE identity is locked — unlock encrypted chats to send messages");
      }
      if (!payload) return originalSendMessage(payload, options);
      if (isEnvelope(payload.text) || isKeyslideControl(payload.text)) {
        return originalSendMessage(payload, options);
      }

      const myId = getMyId();
      if (!myId) throw new Error("E2EE identity is locked — sender id missing");
      const record = channelRecord(cid);
      if (!record.current) {
        // self-heal: provision the conversation key right before first send
        await ensureChannelReady(channel);
      }
      if (!channelRecord(cid).current) {
        throw new Error("E2EE: channel key is not ready");
      }

      const hasAttachments =
        Array.isArray(payload.attachments) && payload.attachments.length > 0;
      if (!hasAttachments && typeof payload.text !== "string") {
        return originalSendMessage(payload, options);
      }

      const plaintext = typeof payload.text === "string" ? payload.text : "";
      let prepared = { items: [], sanitized: [] };
      if (hasAttachments) {
        prepared = await prepareAttachmentsForSend(payload.attachments);
      }

      // Files and long captions both live inside the 5000-char Stream text cap.
      // Refuse before sending rather than silently dropping the manifest.
      const envelopeBody = prepared.items.length
        ? JSON.stringify({ __smatt: prepared.items, t: plaintext })
        : plaintext;
      const segments = segmentPlaintext(envelopeBody);
      if (prepared.items.length && segments.length > 1) {
        throw new Error(
          "This message is too long for its attachments. Shorten the text or send the files separately."
        );
      }

      const outgoing = { ...payload };
      delete outgoing.__sm1Att;
      delete outgoing.__sm1Decoded;
      delete outgoing.__sm1Envelope;
      if (hasAttachments) outgoing.attachments = prepared.sanitized;

      if (segments.length === 1) {
        const envelope = await buildEnvelopeText(cid, myId, envelopeBody);
        if (envelope.length > 4900) {
          throw new Error("Message plus attachments is too large. Send fewer or shorter file names.");
        }
        const response = await originalSendMessage({ ...outgoing, text: envelope }, options);
        if (response?.message) {
          response.message = { ...response.message, text: plaintext };
          if (prepared.items.length) {
            applyAttachmentManifest(response.message, prepared.items, cid);
          }
        }
        return response;
      }

      // multipart path
      const root = randomHex(8);
      let lastResponse = null;
      for (let i = 0; i < segments.length; i += 1) {
        const body = JSON.stringify({ __smmp: { root, i, n: segments.length, t: segments[i] } });
        const envelope = await buildEnvelopeText(cid, myId, body);
        const segmentPayload = { ...outgoing, text: envelope };
        if (i > 0) segmentPayload.id = `${payload?.id ?? ""}-sm${i}`;
        lastResponse = await originalSendMessage(segmentPayload, options);
      }
      if (lastResponse?.message) {
        lastResponse.message = { ...lastResponse.message, text: plaintext };
      }
      return lastResponse;
    };

    /* rotation triggers on membership changes */
    const trackMembership = () => {
      const ids = memberIdsOf(channel);
      const fingerprint = ids.slice().sort().join("|");
      const previous = memberFingerprints.get(cid);
      memberFingerprints.set(cid, fingerprint);
      return previous && previous !== fingerprint;
    };
    trackMembership(); // baseline

    const scheduleRotation = () => {
      trackMembership();
      const baseline = channelRecord(cid).gen ?? 0;
      const myId = getMyId();
      const leader = [...memberIdsOf(channel)].sort()[0];

      // The leader rotates immediately; everyone else holds a fallback timer
      // so a removed/offline leader can never freeze key rotation forever.
      const delay = myId && myId === leader ? 0 : 4000;
      const existing = rotationTimers.get(cid);
      if (existing) clearTimeout(existing);

      const timer = setTimeout(() => {
        rotationTimers.delete(cid);
        if (!isIdentityUnlocked()) return;
        // Any adopted control at a newer generation means someone rotated.
        if ((channelRecord(cid).gen ?? 0) > baseline) return;
        maybeRotate(channel);
      }, delay);
      rotationTimers.set(cid, timer);
    };

    channel.on?.("member.added", scheduleRotation);
    channel.on?.("member.removed", scheduleRotation);

    return channel;
  };

  /* patch client.channel() factory so every channel is protected */
  const originalChannelFactory = client.channel.bind(client);
  client.channel = function sm1ChannelFactory(type, idOrOptional, custom) {
    const channel = originalChannelFactory(type, idOrOptional, custom);
    return perChanel(channel);
  };

  /* Edit-side: client.updateMessage (used by the edit UI) */
  if (typeof client.updateMessage === "function") {
    const originalUpdateMessage = client.updateMessage.bind(client);
    client.updateMessage = async function sm1PatchedUpdateMessage(message, userId, options) {
      if (!isIdentityUnlocked()) {
        throw new Error("E2EE identity is locked — unlock encrypted chats to edit messages");
      }
      if (!message || typeof message.text !== "string") {
        return originalUpdateMessage(message, userId, options);
      }
      if (isEnvelope(message.text) || isKeyslideControl(message.text)) {
        return originalUpdateMessage(message, userId, options);
      }

      const cid = message.cid;
      if (!cid) throw new Error("E2EE: message channel missing");
      if (!channelRecord(cid).current) {
        throw new Error("E2EE: channel key is not ready");
      }
      const myId = getMyId();
      if (!myId) throw new Error("E2EE identity is locked — sender id missing");

      const plaintext = message.text;
      const manifest = Array.isArray(message.__sm1Att)
        ? message.__sm1Att
        : (message.attachments ?? [])
            .map((attachment) => attachment?.__sm1)
            .filter(Boolean);
      const body = manifest.length
        ? JSON.stringify({ __smatt: manifest, t: plaintext })
        : plaintext;
      const encrypted = await buildEnvelopeText(cid, myId, body);
      const outgoing = { ...message, text: encrypted };
      delete outgoing.__sm1Att;
      delete outgoing.__sm1Decoded;
      delete outgoing.__sm1Envelope;
      if (manifest.length) {
        outgoing.attachments = sanitizeAttachmentList(message.attachments, manifest);
      }
      const response = await originalUpdateMessage(outgoing, userId, options);
      if (response?.message) {
        response.message = { ...response.message, text: plaintext };
        if (manifest.length) applyAttachmentManifest(response.message, manifest, cid);
      }
      return response;
    };
  }

  return client;
}

/* -------------------------------------------------------------------------- */
/* Multipart assembly                                                          */
/* -------------------------------------------------------------------------- */

function segmentPlaintext(plaintext) {
  if (utf8.encode(plaintext).length <= MAX_PLAINTEXT_BYTES) return [plaintext];
  const segments = [];
  let current = "";
  let bytes = 0;
  // Split on code points, never in the middle of a surrogate pair, and measure
  // UTF-8 bytes (Arabic/CJK text is multi-byte while Stream's cap is in chars).
  for (const char of plaintext) {
    const size = utf8.encode(char).length;
    if (bytes + size > MAX_PLAINTEXT_BYTES) {
      segments.push(current);
      current = "";
      bytes = 0;
    }
    current += char;
    bytes += size;
  }
  if (current) segments.push(current);
  return segments;
}

const partCache = new Map(); // rootKey → { n, chunks: Map<i,string>, head, at }
let activeClient = null;
let transportBatchDepth = 0;

async function ingestMultipart(result, cid, message) {
  const { senderId, root } = result;
  const n = Number(result.n);
  const index = Number(result.i);
  if (
    typeof root !== "string" ||
    !root ||
    !Number.isInteger(n) ||
    n < 1 ||
    n > 32 ||
    !Number.isInteger(index) ||
    index < 0 ||
    index >= n
  ) {
    return { replace: { text: LOCKED_TEXT } };
  }

  const rootKey = `${cid}|${senderId}|${root}`;
  let record = partCache.get(rootKey);
  if (!record || record.n !== n) {
    record = { n, chunks: new Map(), head: null, at: Date.now() };
    partCache.set(rootKey, record);
  }
  record.at = Date.now();
  if (typeof result.t === "string") record.chunks.set(index, result.t);
  if (index === 0 && message) record.head = message;

  if (partCache.size > 64) {
    const cutoff = Date.now() - 5 * 60 * 1000;
    for (const [key, value] of partCache) if (value.at < cutoff) partCache.delete(key);
  }

  if (record.chunks.size < record.n || !record.head) {
    // Head renders an ellipsis until every segment is present; others stay hidden.
    return index === 0 ? { replace: { text: "\u2026" } } : { consume: true };
  }

  const joined = [...record.chunks.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([, chunk]) => chunk)
    .join("");
  partCache.delete(rootKey);

  // The head may already be hydrated (live event before the last segment).
  // Mutate it in place for REST batches; dispatch a synthetic update for live
  // events so React re-renders the completed message.
  const head = record.head;
  head.text = joined;
  if (transportBatchDepth === 0 && activeClient && head.id) {
    if (!head.cid) head.cid = cid;
    queueMicrotask(() => {
      try {
        activeClient.dispatchEvent({ type: "message.updated", cid, message: head });
      } catch { /* best-effort */ }
    });
  }
  return index === 0 ? { replace: { text: joined } } : { consume: true }; // non-head segments are hidden
}

/* -------------------------------------------------------------------------- */
/* Channel CK provisioning / recovery / rotation                               */
/* -------------------------------------------------------------------------- */

export async function ensureChannelReady(channel) {
  if (!channel?.cid) return { ready: false, reason: "no-channel" };
  if (!isIdentityUnlocked()) return { ready: false, reason: "identity-locked" };
  const cid = channel.cid;
  const record = channelRecord(cid);
  if (record.current) return { ready: true, cid };

  try {
    await recoverChannelKeyFromHistory(channel);
    if (record.current) return { ready: true, cid };
    await createAndSlide(channel);
  } catch (error) {
    // Opening a chat must never fail because key provisioning hit a transient
    // network/Stream error. The UI opens read-only and can retry.
    return { ready: Boolean(record.current), cid, reason: error?.message || "key-provisioning-failed" };
  }
  return { ready: Boolean(record.current), cid, reason: record.current ? undefined : "no-key" };
}

/** Adopt every keyslide in history (late devices / refresh / new members). */
export async function recoverChannelKeyFromHistory(channel) {
  let adoptedAny = false;
  try {
    const messages = channel.state?.messages ?? [];
    const cid = channel.cid;

    // Oldest → newest so a later generation wins deterministically.
    for (const message of messages) {
      const text = message?.text;

      if (isKeyslideControl(text)) {
        const opened = await openKeyslideControl(cid, text);
        if (opened?.ok && opened.adopted === "yes") adoptedAny = true;
        continue;
      }

      if (!isEnvelope(text)) continue;
      const opened = await openEnvelope(cid, text);
      if (
        opened?.ok === "control" &&
        opened.kind === "keyslide" &&
        opened.adopted === "yes"
      ) {
        adoptedAny = true;
      }
    }

    // A keyslide is posted only on creation/rotation, so in a long channel it
    // may be far outside the 25-message window loaded by the UI. Page backwards
    // through the API until we find one (bounded) before creating a new key.
    if (channelRecord(cid).current) return true;
    const client = channel.getClient?.();
    if (client?.post && channel.type && channel.id) {
      const queryURL =
        `/channels/${encodeURIComponent(channel.type)}/${encodeURIComponent(channel.id)}/query`;
      for (let page = 0; page < 5; page += 1) {
        let response;
        try {
          response = await client.post(queryURL, {
            data: {},
            state: true,
            messages: { limit: 100, offset: page * 100 },
          });
        } catch {
          break;
        }
        if (channelRecord(cid).current) return true;
        if (!Array.isArray(response?.messages) || response.messages.length === 0) break;
      }
    }
  } catch { /* best-effort */ }
  return adoptedAny;
}

async function createAndSlide(channel, { rotate = false } = {}) {
  const cid = channel.cid;
  const record = channelRecord(cid);
  if (record.current && !rotate) return;

  if (!record.rotating) {
    record.rotating = (async () => {
      try {
        const myId = getMyId();
        if (!myId) throw new Error("E2EE identity is not unlocked");

        const kid = randomHex(8);
        const ck = randomBytes32(32);
        const wrapped = await wrapForMembers(cid, ck, memberIdsOf(channel));
        // Never create a key we ourselves cannot recover.
        if (!wrapped[myId]) throw new Error("E2EE: could not wrap the channel key for this device");

        const gen = Math.max(record.gen ?? 0, record.maxGen ?? 0) + 1;
        const controlText = await buildKeyslideControl(cid, { kid, gen, keys: wrapped });
        if (typeof channel.__sm1RawSend !== "function") {
          throw new Error("E2EE: channel is not crypto-enabled");
        }

        const previous = { current: record.current, gen: record.gen ?? 0 };
        record.keys.set(kid, ck);
        record.current = kid;
        record.gen = gen;
        persistChannelKeys();

        try {
          await channel.__sm1RawSend.call(channel, { text: controlText, silent: true });
        } catch (error) {
          // Roll back so we never advertise a key that nobody received, but do
          // not clobber a concurrent sibling slide adopted while awaiting send.
          record.keys.delete(kid);
          if (record.current === kid) record.current = previous.current;
          if ((record.gen ?? 0) === gen) record.gen = previous.gen;
          persistChannelKeys();
          throw error;
        }
      } finally {
        record.rotating = null;
      }
    })();
  }
  return record.rotating;
}

function memberIdsOf(channel) {
  const members = channel?.state?.members ?? {};
  const ids = Object.values(members)
    .map((member) => member?.user_id ?? member?.user?.id)
    .filter(Boolean);
  const myId = getMyId();
  if (myId) ids.push(myId);
  return [...new Set(ids)];
}

/**
 * Rotate the channel key. Called by the membership scheduler only, so the
 * leader-first/fallback policy lives in one place.
 */
export async function maybeRotate(channel) {
  try {
    if (!isIdentityUnlocked()) return;
    await createAndSlide(channel, { rotate: true });
  } catch (error) {
    console.error("E2EE key rotation failed:", error?.message || error);
  }
}

/* -------------------------------------------------------------------------- */
/* Media (call) session keys — travel through the SM-1 channel                 */
/* -------------------------------------------------------------------------- */

const MEDIA_KEY_STORAGE = "sm1.mediakeys";

export function ingestMediaKeys(payload) {
  const map = readMediaKeyStore();
  for (const [callId, key] of Object.entries(payload?.calls ?? {})) {
    if (typeof callId === "string" && typeof key === "string" && key.length >= 40) {
      map[callId] = key;
    }
  }
  try {
    sessionStorage.setItem(MEDIA_KEY_STORAGE, JSON.stringify(map));
  } catch { /* ignore */ }
}

function readMediaKeyStore() {
  try {
    return JSON.parse(sessionStorage.getItem(MEDIA_KEY_STORAGE) ?? "{}");
  } catch {
    return {};
  }
}

/** Publish media keys for one or more calls inside the E2EE channel. */
export async function publishMediaKeys(channel, calls) {
  const myId = getMyId();
  if (!myId || !channel?.cid) return false;
  const body = JSON.stringify({ __smmk: { calls } });
  const envelopeText = await buildEnvelopeText(channel.cid, myId, body);
  if (channel.__sm1RawSend) {
    await channel.__sm1RawSend.call(channel, { text: envelopeText, silent: true });
  } else {
    await channel.sendMessage({ text: envelopeText, silent: true });
  }
  ingestMediaKeys({ calls });
  return true;
}

export function getMediaCallKey(callId) {
  return readMediaKeyStore()[callId] ?? null;
}

/**
 * Recovery for late devices (fresh tab / reconnect): the identity vault still
 * holds this channel's CK-private bits, so keyslide + media-key envelopes that
 * are already in channel history can be re-opened. Returns true once the key
 * for `callId` is available locally (or was never missing).
 */
export async function recoverCallKeyFromHistory(channel, callId) {
  try {
    if (!isIdentityUnlocked()) return false;
    await ensureChannelReady(channel); // adopt the channel CK from history

    const messages = channel.state?.messages ?? [];
    for (let i = messages.length - 1; i >= 0; i -= 1) {
      const text = messages[i]?.text;
      if (!isEnvelope(text)) continue;
      let opened = null;
      try {
        opened = await openEnvelope(channel.cid, text);
      } catch {
        continue;
      }
      if (opened?.ok === "control" && opened.kind === "mediakeys") {
        ingestMediaKeys(opened.payload);
        if (opened.payload?.calls?.[callId]) return true;
      }
    }
  } catch {
    /* best-effort — E2EE degrades to DTLS-SRTP, media keeps flowing */
  }
  return Boolean(getMediaCallKey(callId));
}

/* Logout must destroy per-channel plaintext keys kept in module memory and
 * in the tab's session storage. */
subscribeVault((event) => {
  if (event?.type === "locked") {
    try {
      for (let i = sessionStorage.length - 1; i >= 0; i -= 1) {
        const key = sessionStorage.key(i);
        if (key?.startsWith(CHANNEL_STORAGE_PREFIX)) sessionStorage.removeItem(key);
      }
    } catch { /* ignore */ }
    clearChannelState();
    return;
  }
  if (event?.type === "unlocked") restoreChannelKeys(getMyId());
});

export const engineDebug = { channels };
