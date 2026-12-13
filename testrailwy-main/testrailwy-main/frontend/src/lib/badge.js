const BASE_ICON = "/icon-192.png";
let baseImage = null;
let baseLoading = null;

const loadBase = () => {
  if (baseImage) return Promise.resolve(baseImage);
  if (!baseLoading) {
    baseLoading = new Promise((resolve) => {
      const img = new Image();
      img.onload = () => {
        baseImage = img;
        resolve(img);
      };
      img.onerror = () => resolve(null);
      img.src = BASE_ICON;
    });
  }
  return baseLoading;
};

const iconLinks = () => Array.from(document.querySelectorAll('link[rel="icon"]'));

let originals = null;
const remember = () => {
  if (originals) return;
  originals = iconLinks().map((l) => ({ link: l, href: l.getAttribute("href"), type: l.getAttribute("type") }));
};

const BASE_TITLE = "Streamify";

/** WhatsApp-style: red count bubble on the favicon + "(n)" in the tab title. */
export async function updateBadge(count) {
  if (typeof document === "undefined") return;
  remember();

  document.title = count > 0 ? `(${count > 99 ? "99+" : count}) ${BASE_TITLE}` : BASE_TITLE;

  try {
    if (count > 0) navigator.setAppBadge?.(count);
    else navigator.clearAppBadge?.();
  } catch {
    /* unsupported */
  }

  if (count <= 0) {
    originals?.forEach(({ link, href, type }) => {
      link.setAttribute("href", href);
      if (type) link.setAttribute("type", type);
    });
    return;
  }

  const img = await loadBase();
  if (!img) return;
  const size = 64;
  const canvas = document.createElement("canvas");
  canvas.width = size;
  canvas.height = size;
  const g = canvas.getContext("2d");
  g.drawImage(img, 0, 0, size, size);

  const label = count > 99 ? "99+" : String(count);
  const r = label.length > 2 ? 19 : label.length > 1 ? 17 : 15;
  const cx = size - r;
  const cy = r;
  g.beginPath();
  g.arc(cx, cy, r, 0, Math.PI * 2);
  g.fillStyle = "#EF4444";
  g.fill();
  g.lineWidth = 3;
  g.strokeStyle = "#FFFFFF";
  g.stroke();
  g.fillStyle = "#FFFFFF";
  g.font = `bold ${label.length > 2 ? 17 : 22}px Arial, sans-serif`;
  g.textAlign = "center";
  g.textBaseline = "middle";
  g.fillText(label, cx, cy + 1);

  const dataUrl = canvas.toDataURL("image/png");
  iconLinks().forEach((l) => {
    l.setAttribute("type", "image/png");
    l.setAttribute("href", dataUrl);
  });
}
