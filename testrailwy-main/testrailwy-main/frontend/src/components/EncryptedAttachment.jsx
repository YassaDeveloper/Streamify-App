import { useCallback, useEffect, useMemo, useState } from "react";
import { Attachment as DefaultAttachment } from "stream-chat-react";
import { useT } from "../i18n";
import {
  AlertTriangleIcon,
  DownloadIcon,
  ExternalLinkIcon,
  FileTextIcon,
  ImageIcon,
  Loader2Icon,
  RefreshCwIcon,
} from "lucide-react";
import {
  ensureAttachmentDecrypted,
  peekDecrypted,
} from "../lib/crypto/attachments.js";

const formatBytes = (bytes) => {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let value = n;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 && unit > 0 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
};

const isImageType = (mime) => /^image\/(png|jpe?g|gif|webp|avif|bmp|svg\+xml)$/i.test(mime || "");

const EncryptedAttachmentItem = ({ attachment }) => {
  const t = useT();
  const meta = attachment.__sm1;
  const [blobUrl, setBlobUrl] = useState(() => (meta?.u ? peekDecrypted(meta.u) : null));
  const [phase, setPhase] = useState(blobUrl ? "ready" : "idle");
  const [error, setError] = useState("");
  const image = isImageType(meta?.t);

  const decrypt = useCallback(async () => {
    if (!meta?.u) return null;
    const cached = peekDecrypted(meta.u);
    if (cached) {
      setBlobUrl(cached);
      setPhase("ready");
      return cached;
    }
    setPhase("loading");
    setError("");
    try {
      const url = await ensureAttachmentDecrypted(meta);
      setBlobUrl(url);
      setPhase("ready");
      return url;
    } catch (err) {
      setError(err?.message || "Could not decrypt this attachment.");
      setPhase("error");
      return null;
    }
  }, [meta]);

  useEffect(() => {
    if (image && phase === "idle") {
      decrypt();
    }
  }, [decrypt, image, phase]);

  const openAttachment = async (download) => {
    const url = blobUrl ?? (await decrypt());
    if (!url) return;
    if (download) {
      const link = document.createElement("a");
      link.href = url;
      link.download = meta.n || "file";
      link.rel = "noopener";
      document.body.appendChild(link);
      link.click();
      link.remove();
      return;
    }
    window.open(url, "_blank", "noopener,noreferrer");
  };

  const name = meta?.n || t("Encrypted file");

  if (image) {
    return (
      <div className="my-1 max-w-sm overflow-hidden rounded-xl border border-base-300 bg-base-200/40">
        {phase === "ready" && blobUrl ? (
          <button
            type="button"
            onClick={() => openAttachment(false)}
            className="block w-full cursor-zoom-in"
            title={t("Open {name}", { name })}
          >
            <img
              src={blobUrl}
              alt={name}
              className="max-h-80 w-full object-contain"
              onError={() => {
                setError(t("The decrypted image could not be displayed."));
                setPhase("error");
              }}
            />
          </button>
        ) : phase === "error" ? (
          <div className="flex flex-col items-center gap-2 p-4 text-sm text-error">
            <AlertTriangleIcon className="size-6" />
            <span>{error || t("Could not decrypt this image.")}</span>
            <button type="button" className="btn btn-xs gap-1" onClick={decrypt}>
              <RefreshCwIcon className="size-3" /> {t("Retry")}
            </button>
          </div>
        ) : (
          <div className="flex h-40 items-center justify-center gap-2 text-sm opacity-70">
            <Loader2Icon className="size-5 animate-spin" />
            {t("Decrypting image…")}
          </div>
        )}
        <div className="flex items-center justify-between gap-2 border-t border-base-300 px-3 py-2 text-xs">
          <span className="truncate" title={name}>{name}</span>
          <span className="shrink-0 opacity-60">{formatBytes(meta?.z)}</span>
        </div>
      </div>
    );
  }

  return (
    <div className="my-1 flex max-w-sm items-center gap-3 rounded-xl border border-base-300 bg-base-200/40 px-3 py-2">
      <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/15 text-primary">
        {image ? <ImageIcon className="size-5" /> : <FileTextIcon className="size-5" />}
      </span>
      <div className="min-w-0 flex-1">
        <p className="truncate text-sm font-medium" title={name}>{name}</p>
        <p className="text-xs opacity-60">{formatBytes(meta?.z)}</p>
        {phase === "error" && (
          <p className="mt-1 text-xs text-error">{error || t("Could not decrypt this file.")}</p>
        )}
      </div>
      {phase === "loading" ? (
        <Loader2Icon className="size-4 shrink-0 animate-spin opacity-70" />
      ) : phase === "error" ? (
        <button type="button" className="btn btn-ghost btn-xs" onClick={decrypt} title={t("Retry")}>
          <RefreshCwIcon className="size-4" />
        </button>
      ) : (
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            className="btn btn-ghost btn-xs"
            onClick={() => openAttachment(false)}
            title={t("Open decrypted file")}
          >
            <ExternalLinkIcon className="size-4" />
          </button>
          <button
            type="button"
            className="btn btn-ghost btn-xs"
            onClick={() => openAttachment(true)}
            title={t("Download decrypted file")}
          >
            <DownloadIcon className="size-4" />
          </button>
        </div>
      )}
    </div>
  );
};

/**
 * Message attachment renderer for encrypted files.
 *
 * Normal (unencrypted) attachments still use Stream's stock renderer. Anything
 * tagged `__sm1` is fetched as ciphertext and only shown after AES-GCM
 * authentication succeeds, so a ciphertext URL can never flash as an image.
 */
const EncryptedAttachment = ({ attachments, ...props }) => {
  const encrypted = useMemo(
    () => (attachments ?? []).filter((attachment) => attachment?.__sm1),
    [attachments]
  );
  const normal = useMemo(
    () => (attachments ?? []).filter((attachment) => !attachment?.__sm1),
    [attachments]
  );

  return (
    <div className="flex flex-col">
      {encrypted.map((attachment) => (
        <EncryptedAttachmentItem key={attachment.__sm1.id} attachment={attachment} />
      ))}
      {normal.length > 0 && <DefaultAttachment {...props} attachments={normal} />}
    </div>
  );
};

export default EncryptedAttachment;
