import { useEffect, useRef } from "react";
import { useQuery } from "@tanstack/react-query";
import { getChatUnread, getUnreadNotifications } from "../lib/api";
import { updateBadge } from "../lib/badge";
import { playNotificationSound } from "../lib/sound";
import { useNotifyPrefs } from "../lib/notifyPrefs";
import { tNow } from "../i18n";

/**
 * Invisible component mounted once inside <Layout>:
 *  - total unread = friend-request notifications + unread chat/group messages
 *  - paints that total on the favicon + tab title (down as things are read)
 *  - on an INCREASE: plays the sound and shows a desktop notification
 * Message text is never shown: chats are end-to-end encrypted.
 */
const NotificationManager = () => {
  const { data: notifCount = 0 } = useQuery({
    queryKey: ["unreadNotifCount"],
    queryFn: getUnreadNotifications,
    refetchInterval: 8000,
    refetchIntervalInBackground: true,
    retry: false,
  });
  const { data: chatCount = 0 } = useQuery({
    queryKey: ["unreadChatCount"],
    queryFn: getChatUnread,
    refetchInterval: 6000,
    refetchIntervalInBackground: true,
    retry: false,
  });

  const total = (Number(notifCount) || 0) + (Number(chatCount) || 0);
  const prev = useRef(null);
  const prevChat = useRef(null);
  const prevNotif = useRef(null);

  useEffect(() => {
    updateBadge(total);
  }, [total]);

  useEffect(() => {
    if (prev.current === null) {
      // first load: do not announce what was already there
      prev.current = total;
      prevChat.current = chatCount;
      prevNotif.current = notifCount;
      return;
    }
    const gainedChat = chatCount > prevChat.current;
    const gainedNotif = notifCount > prevNotif.current;
    prev.current = total;
    prevChat.current = chatCount;
    prevNotif.current = notifCount;
    if (!gainedChat && !gainedNotif) return;

    const { sound, browser } = useNotifyPrefs.getState();
    if (sound) playNotificationSound();

    if (
      browser &&
      typeof Notification !== "undefined" &&
      Notification.permission === "granted" &&
      document.hidden
    ) {
      try {
        const body = gainedChat ? tNow("You have new messages") : tNow("You have a new notification");
        const n = new Notification("Streamify", {
          body,
          icon: "/icon-192.png",
          badge: "/icon-192.png",
          tag: "streamify-unread",
          renotify: true,
        });
        n.onclick = () => {
          window.focus();
          window.location.assign(gainedChat ? "/friends" : "/notifications");
          n.close();
        };
      } catch {
        /* some mobile browsers only allow service-worker notifications */
      }
    }
  }, [total, chatCount, notifCount]);

  return null;
};

export default NotificationManager;
