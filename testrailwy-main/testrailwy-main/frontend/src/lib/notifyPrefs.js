import { create } from "zustand";

const KEY = "streamify-notify-prefs";

const load = () => {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || "{}");
    return { browser: saved.browser !== false, sound: saved.sound !== false };
  } catch {
    return { browser: true, sound: true };
  }
};

/** Local (per-device) alert preferences. Email alerts live on the server. */
export const useNotifyPrefs = create((set, get) => ({
  ...load(),
  setPref: (name, value) => {
    set({ [name]: value });
    try {
      const { browser, sound } = get();
      localStorage.setItem(KEY, JSON.stringify({ browser, sound }));
    } catch {
      /* storage can be unavailable */
    }
  },
}));
