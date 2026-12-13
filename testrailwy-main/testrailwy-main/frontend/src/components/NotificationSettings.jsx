import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import toast from "react-hot-toast";
import { BellRingIcon, MailIcon, Volume2Icon } from "lucide-react";
import useAuthUser from "../hooks/useAuthUser";
import { updateNotificationPrefs } from "../lib/api";
import { useNotifyPrefs } from "../lib/notifyPrefs";
import { playNotificationSound } from "../lib/sound";
import { useT } from "../i18n";

const supported = typeof Notification !== "undefined";

const Row = ({ icon, title, hint, children }) => (
  <div className="flex items-center justify-between gap-3 rounded-xl border border-base-300 p-3">
    <div className="flex items-center gap-3 min-w-0">
      {icon}
      <div className="min-w-0">
        <p className="font-medium text-sm">{title}</p>
        {hint && <p className="text-xs opacity-60">{hint}</p>}
      </div>
    </div>
    {children}
  </div>
);

const NotificationSettings = () => {
  const t = useT();
  const { authUser } = useAuthUser();
  const queryClient = useQueryClient();
  const { browser, sound, setPref } = useNotifyPrefs();
  const [permission, setPermission] = useState(supported ? Notification.permission : "unsupported");

  const { mutate: saveEmailPref, isPending } = useMutation({
    mutationFn: updateNotificationPrefs,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["authUser"] });
      toast.success(t("Notification settings saved"));
    },
    onError: (error) =>
      toast.error(t(error?.response?.data?.message || "Failed to update profile")),
  });

  const toggleBrowser = async (checked) => {
    if (!checked) return setPref("browser", false);
    if (!supported) return toast.error(t("This browser does not support notifications"));
    let result = Notification.permission;
    if (result === "default") result = await Notification.requestPermission();
    setPermission(result);
    if (result === "granted") {
      setPref("browser", true);
      toast.success(t("Browser notifications enabled"));
    } else {
      setPref("browser", false);
      toast.error(t("Notifications are blocked. Allow them from your browser's site settings."));
    }
  };

  const toggleSound = (checked) => {
    setPref("sound", checked);
    if (checked) playNotificationSound();
  };

  const browserOn = browser && permission === "granted";
  const emailOn = authUser?.emailNotifications !== false;

  return (
    <div className="space-y-3">
      <div className="divider">{t("Notifications")}</div>

      <Row
        icon={<BellRingIcon className="size-5 text-primary shrink-0" />}
        title={t("Browser notifications")}
        hint={
          permission === "denied"
            ? t("Blocked by your browser — allow notifications in site settings")
            : t("Get an alert when you receive messages while this tab is in the background")
        }
      >
        <input
          type="checkbox"
          className="toggle toggle-primary toggle-sm"
          checked={browserOn}
          disabled={!supported || permission === "denied"}
          onChange={(e) => toggleBrowser(e.target.checked)}
        />
      </Row>

      <Row icon={<Volume2Icon className="size-5 text-primary shrink-0" />} title={t("Notification sound")} hint={t("Play a sound for new messages and notifications")}>
        <div className="flex items-center gap-2">
          <button type="button" className="btn btn-ghost btn-xs" onClick={playNotificationSound}>
            {t("Test")}
          </button>
          <input
            type="checkbox"
            className="toggle toggle-primary toggle-sm"
            checked={sound}
            onChange={(e) => toggleSound(e.target.checked)}
          />
        </div>
      </Row>

      <Row
        icon={<MailIcon className="size-5 text-primary shrink-0" />}
        title={t("Email alerts")}
        hint={t("Email me when I have unread messages while I'm away")}
      >
        <input
          type="checkbox"
          className="toggle toggle-primary toggle-sm"
          checked={emailOn}
          disabled={isPending}
          onChange={(e) => saveEmailPref({ emailNotifications: e.target.checked })}
        />
      </Row>
    </div>
  );
};

export default NotificationSettings;
