let ctx = null;

const getCtx = () => {
  if (ctx) return ctx;
  const Ctor = window.AudioContext || window.webkitAudioContext;
  if (!Ctor) return null;
  ctx = new Ctor();
  return ctx;
};

// Browsers only allow audio after a user gesture: unlock on the first one.
if (typeof window !== "undefined") {
  const unlock = () => {
    try {
      getCtx()?.resume?.();
    } catch {
      /* ignore */
    }
  };
  ["pointerdown", "keydown", "touchstart"].forEach((evt) =>
    window.addEventListener(evt, unlock, { once: true, passive: true })
  );
}

/** Short two-tone "ding" generated with WebAudio (no audio file needed). */
export function playNotificationSound() {
  try {
    const audio = getCtx();
    if (!audio) return;
    if (audio.state === "suspended") audio.resume().catch(() => {});
    const now = audio.currentTime;
    [
      [880, 0],
      [1320, 0.12],
    ].forEach(([freq, offset]) => {
      const osc = audio.createOscillator();
      const gain = audio.createGain();
      osc.type = "sine";
      osc.frequency.value = freq;
      gain.gain.setValueAtTime(0.0001, now + offset);
      gain.gain.exponentialRampToValueAtTime(0.25, now + offset + 0.02);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + offset + 0.28);
      osc.connect(gain).connect(audio.destination);
      osc.start(now + offset);
      osc.stop(now + offset + 0.3);
    });
  } catch {
    /* sound is best-effort */
  }
}
