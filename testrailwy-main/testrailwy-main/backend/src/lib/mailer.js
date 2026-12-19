/**
 * Minimal transactional mailer.
 *  1. RESEND_API_KEY  → Resend HTTPS API (works on hosts that block SMTP)
 *  2. BREVO_API_KEY   → Brevo HTTPS API (works on hosts that block SMTP)
 *  3. SMTP_HOST (+ SMTP_PORT/SMTP_USER/SMTP_PASS) → nodemailer
 *  4. none → email alerts are skipped (logged once), nothing breaks.
 * MAIL_FROM = sender, e.g. "Streamify <no-reply@yourdomain.com>".
 * Emails never contain message content (chats are end-to-end encrypted).
 */
let warned = false;
let smtpTransport = null;

export const appUrl = () =>
  (process.env.APP_URL ||
    (process.env.RAILWAY_PUBLIC_DOMAIN ? `https://${process.env.RAILWAY_PUBLIC_DOMAIN}` : "") ||
    "https://streamify-app-production.up.railway.app").replace(/\/$/, "");

export const mailEnabled = () =>
  Boolean(process.env.RESEND_API_KEY || process.env.BREVO_API_KEY || process.env.SMTP_HOST);

const parseSender = (from) => {
  const m = /^\s*(.*?)\s*<([^>]+)>\s*$/.exec(String(from || ""));
  if (m) return { name: m[1] || "Streamify", email: m[2].trim() };
  return { name: "Streamify", email: String(from || "").trim() };
};

export async function sendMail({ to, subject, html, text }) {
  const from = process.env.MAIL_FROM || process.env.SMTP_FROM || "Streamify <onboarding@resend.dev>";
  try {
    if (process.env.RESEND_API_KEY) {
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ from, to: [to], subject, html, text }),
      });
      if (!res.ok) throw new Error(`Resend ${res.status}`);
      return true;
    }
    if (process.env.BREVO_API_KEY) {
      const res = await fetch("https://api.brevo.com/v3/smtp/email", {
        method: "POST",
        headers: {
          "api-key": process.env.BREVO_API_KEY,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          sender: parseSender(from),
          to: [{ email: to }],
          subject,
          htmlContent: html,
          textContent: text,
        }),
      });
      if (!res.ok) throw new Error(`Brevo ${res.status}`);
      return true;
    }
    if (process.env.SMTP_HOST) {
      if (!smtpTransport) {
        const nodemailer = (await import("nodemailer")).default;
        const port = Number(process.env.SMTP_PORT || 587);
        smtpTransport = nodemailer.createTransport({
          host: process.env.SMTP_HOST,
          port,
          secure: port === 465,
          auth: process.env.SMTP_USER
            ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
            : undefined,
        });
      }
      await smtpTransport.sendMail({ from, to, subject, html, text });
      return true;
    }
    if (!warned) {
      warned = true;
      console.log("[mail] No RESEND_API_KEY / BREVO_API_KEY / SMTP_HOST configured — email alerts are disabled.");
    }
    return false;
  } catch (error) {
    console.error("[mail] send failed:", error?.message || error);
    return false;
  }
}

const layout = (inner) => `<!doctype html><html><body style="margin:0;background:#f3f4f6;font-family:Arial,Helvetica,sans-serif">
<div style="max-width:520px;margin:24px auto;background:#fff;border-radius:14px;overflow:hidden">
<div style="background:linear-gradient(135deg,#6366F1,#06B6D4);padding:18px 24px;color:#fff;font-size:20px;font-weight:bold">Streamify</div>
<div style="padding:24px;color:#111827;line-height:1.7">${inner}</div>
<div style="padding:14px 24px;background:#f9fafb;color:#6b7280;font-size:12px">
You can turn these emails off in Settings → Notifications.<br/>
يمكنك إيقاف هذه الرسائل من الإعدادات ← الإشعارات.</div></div></body></html>`;

const button = (href, ar, en) =>
  `<p><a href="${href}" style="display:inline-block;background:#6366F1;color:#fff;text-decoration:none;padding:10px 22px;border-radius:8px;font-weight:bold">${ar} / ${en}</a></p>`;

const escapeHtml = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );

export async function sendVerificationEmail(to, name, token) {
  const url = `${appUrl()}/verify-email?token=${encodeURIComponent(token)}`;
  const safeName = escapeHtml(name);
  return sendMail({
    to,
    subject: "تأكيد بريدك الإلكتروني على Streamify / Verify your Streamify email",
    text: `مرحباً ${name}، أكد بريدك الإلكتروني من الرابط التالي (صالح 24 ساعة): ${url}\nHi ${name}, verify your email with this link (valid for 24 hours): ${url}`,
    html: layout(
      `<div dir="rtl" style="text-align:right"><p>مرحباً ${safeName}،</p><p>اضغط على الزر لتأكيد بريدك الإلكتروني. الرابط صالح لمدة 24 ساعة.</p></div>
       <hr style="border:none;border-top:1px solid #e5e7eb"/>
       <div dir="ltr" style="text-align:left"><p>Hi ${safeName},</p><p>Click the button to verify your email address. This link is valid for 24 hours.</p></div>
       ${button(url, "تأكيد البريد", "Verify email")}`
    ),
  });
}

export async function sendUnreadMessagesEmail(to, name, count) {
  const url = appUrl();
  const n = count > 0 ? count : null;
  return sendMail({
    to,
    subject: "لديك رسائل جديدة على Streamify / You have new messages on Streamify",
    text: `مرحباً ${name}، لديك ${n ?? "رسائل"} رسائل جديدة بانتظارك: ${url}\nHi ${name}, you have ${n ?? "new"} unread message(s): ${url}`,
    html: layout(
      `<div dir="rtl" style="text-align:right"><p>مرحباً ${name}،</p><p>لديك ${n ? `<b>${n}</b> ` : ""}رسائل جديدة غير مقروءة بانتظارك على المنصة.</p></div>
       <hr style="border:none;border-top:1px solid #e5e7eb"/>
       <div dir="ltr" style="text-align:left"><p>Hi ${name},</p><p>You have ${n ? `<b>${n}</b> ` : ""}unread message(s) waiting for you on the platform.</p></div>
       ${button(url, "افتح المحادثات", "Open chats")}`
    ),
  });
}

export async function sendFriendRequestEmail(to, name, senderName) {
  const url = `${appUrl()}/notifications`;
  return sendMail({
    to,
    subject: "طلب صداقة جديد على Streamify / New friend request on Streamify",
    text: `${senderName} أرسل لك طلب صداقة: ${url}\n${senderName} sent you a friend request: ${url}`,
    html: layout(
      `<div dir="rtl" style="text-align:right"><p>مرحباً ${name}،</p><p><b>${senderName}</b> أرسل لك طلب صداقة.</p></div>
       <hr style="border:none;border-top:1px solid #e5e7eb"/>
       <div dir="ltr" style="text-align:left"><p>Hi ${name},</p><p><b>${senderName}</b> sent you a friend request.</p></div>
       ${button(url, "عرض الطلب", "View request")}`
    ),
  });
}
