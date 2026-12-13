import { Streami18n, enTranslations } from "stream-chat-react";
import "dayjs/locale/ar";

/**
 * Arabic overrides for the Stream chat UI. The complete English table is used
 * as the base so keys we do not translate (date formats, plurals, aria labels)
 * keep working exactly as before.
 */
const AR_OVERRIDES = {
  "Type your message": "اكتب رسالتك",
  Send: "إرسال",
  Reply: "رد",
  "Reply to Message": "الرد على الرسالة",
  "Edit Message": "تعديل الرسالة",
  Delete: "حذف",
  Edited: "معدّلة",
  Delivered: "تم التسليم",
  "Sending...": "جارٍ الإرسال...",
  Thread: "سلسلة الردود",
  Quote: "اقتباس",
  Pin: "تثبيت",
  Unpin: "إلغاء التثبيت",
  Flag: "إبلاغ",
  Mute: "كتم",
  Unmute: "إلغاء الكتم",
  "Mark as unread": "تحديد كغير مقروءة",
  "Message deleted": "تم حذف الرسالة",
  "This message was deleted...": "تم حذف هذه الرسالة...",
  "Message Failed · Click to try again": "فشلت الرسالة · اضغط للمحاولة مرة أخرى",
  "Message Failed · Unauthorized": "فشلت الرسالة · غير مصرّح",
  "Error · Unsent": "خطأ · لم تُرسل",
  "Send Anyway": "أرسل على أي حال",
  "New Messages!": "رسائل جديدة!",
  "Latest Messages": "أحدث الرسائل",
  "Unread messages": "رسائل غير مقروءة",
  "Empty message...": "رسالة فارغة...",
  "Connection failure, reconnecting now...": "انقطع الاتصال، جارٍ إعادة الاتصال...",
  "Error connecting to chat, refresh the page to try again.":
    "تعذّر الاتصال بالمحادثة، حدّث الصفحة وحاول مجددًا.",
  "Attach files": "إرفاق ملفات",
  "Drag your files here": "اسحب ملفاتك إلى هنا",
  "Drag your files here to add to your post": "اسحب ملفاتك إلى هنا لإضافتها",
  "Upload type: \"{{ type }}\" is not allowed": "نوع الملف \"{{ type }}\" غير مسموح",
  "Error uploading attachment": "خطأ في رفع المرفق",
  "Error uploading file": "خطأ في رفع الملف",
  "Error uploading image": "خطأ في رفع الصورة",
  "Wait until all attachments have uploaded": "انتظر حتى تكتمل جميع المرفقات",
  "Close": "إغلاق",
  Cancel: "إلغاء",
  Search: "بحث",
  "Searching...": "جارٍ البحث...",
  "No results found": "لا توجد نتائج",
  "Load more": "عرض المزيد",
  "Slow Mode ON": "الوضع البطيء مفعّل",
  Menu: "القائمة",
  File: "ملف",
  Poll: "استطلاع",
  Anonymous: "مجهول",
  You: "أنت",
  "Voice message": "رسالة صوتية",
  "Message pinned": "تم تثبيت الرسالة",
  "Pinned by": "ثبّتها",
  "Open emoji picker": "فتح الرموز التعبيرية",
  "Close emoji picker": "إغلاق الرموز التعبيرية",
  "{{ user }} is typing...": "{{ user }} يكتب...",
  "{{ users }} and {{ user }} are typing...": "{{ users }} و {{ user }} يكتبون...",
  "{{ users }} and more are typing...": "{{ users }} وآخرون يكتبون...",
  "{{ memberCount }} members": "{{ memberCount }} أعضاء",
  "{{ watcherCount }} online": "{{ watcherCount }} متصل",
  "{{ user }} has been muted": "تم كتم {{ user }}",
  "{{ user }} has been unmuted": "تم إلغاء كتم {{ user }}",
  "🏙 Attachment...": "🏙 مرفق...",
  "Unsupported attachment": "مرفق غير مدعوم",
};

const cache = new Map();

export function getStreamI18n(lang) {
  if (lang !== "ar") return undefined; // default Stream behaviour for English
  if (cache.has(lang)) return cache.get(lang);
  try {
    const instance = new Streami18n({ language: "en" });
    instance.registerTranslation("ar", { ...enTranslations, ...AR_OVERRIDES });
    instance.setLanguage("ar").catch(() => {});
    cache.set(lang, instance);
    return instance;
  } catch {
    return undefined;
  }
}
