import crypto from "crypto";
import User from "../models/User.js";
import { openField } from "./crypto/dbcrypto.js";
import { streamClient } from "./stream.js";
import { mailEnabled, sendUnreadMessagesEmail, sendFriendRequestEmail } from "./mailer.js";

const THROTTLE_MS = 30 * 60 * 1000; // at most one "new messages" email / 30 min / user
const ONLINE_WINDOW_MS = 2 * 60 * 1000;
const CONTROL_PREFIX = "\u27E6SM1K\u27E7";

const emailOf = (user) => (user.emailEnc ? openField("email", user.emailEnc) : user.email || "");

function verifySignature(rawBody, signature) {
  const secret = process.env.STEAM_API_SECRET;
  if (!secret || !signature) return false;
  const expected = crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signature));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function notifyRecipient(userId) {
  const user = await User.findById(userId);
  if (!user || user.emailNotifications === false) return;
  const recentlySeen = user.lastSeen && Date.now() - new Date(user.lastSeen).getTime() < ONLINE_WINDOW_MS;
  if (user.isOnline && recentlySeen) return; // already looking at the site
  if (user.lastUnreadEmailAt && Date.now() - new Date(user.lastUnreadEmailAt).getTime() < THROTTLE_MS) return;

  const to = emailOf(user);
  if (!to) return;

  // claim the throttle slot first so concurrent webhooks cannot double-send
  const claimed = await User.updateOne(
    {
      _id: user._id,
      $or: [
        { lastUnreadEmailAt: null },
        { lastUnreadEmailAt: { $lt: new Date(Date.now() - THROTTLE_MS) } },
      ],
    },
    { $set: { lastUnreadEmailAt: new Date() } }
  );
  if (!claimed.modifiedCount) return;

  let count = 0;
  try {
    count = (await streamClient.getUnreadCount(user._id.toString()))?.total_unread_count || 0;
  } catch {
    /* count is optional */
  }
  const ok = await sendUnreadMessagesEmail(to, user.fullName, count);
  if (!ok) await User.updateOne({ _id: user._id }, { $set: { lastUnreadEmailAt: null } });
}

/** Express handler (raw body) for Stream's webhook. */
export async function streamWebhook(req, res) {
  const raw = req.body; // Buffer (express.raw)
  if (!Buffer.isBuffer(raw) || !verifySignature(raw, req.get("x-signature"))) {
    return res.status(401).json({ message: "Invalid signature" });
  }
  res.status(200).json({ ok: true }); // answer fast; work continues below

  try {
    const event = JSON.parse(raw.toString("utf8"));
    if (event?.type !== "message.new" || !mailEnabled()) return;
    const msg = event.message || {};
    if (msg.silent || msg.type === "system" || msg.type === "deleted") return;
    if (typeof msg.text === "string" && msg.text.startsWith(CONTROL_PREFIX)) return;

    const senderId = event.user?.id || msg.user?.id;
    const memberIds = (event.members || []).map((m) => m.user_id || m.user?.id).filter(Boolean);
    for (const id of memberIds) {
      if (id === senderId) continue;
      await notifyRecipient(id).catch((e) => console.error("[mail] notify failed:", e?.message));
    }
  } catch (error) {
    console.error("[webhook] stream error:", error?.message || error);
  }
}

export async function emailFriendRequest(recipient, senderName) {
  try {
    if (!recipient || recipient.emailNotifications === false || !mailEnabled()) return;
    const to = emailOf(recipient);
    if (to) await sendFriendRequestEmail(to, recipient.fullName, senderName);
  } catch (error) {
    console.error("[mail] friend request email failed:", error?.message || error);
  }
}
