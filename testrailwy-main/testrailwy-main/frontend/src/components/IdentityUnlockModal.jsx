import { useEffect, useState } from "react";
import { KeyRoundIcon, LogOutIcon } from "lucide-react";
import useLogout from "../hooks/useLogout";
import useIdentitySnapshot from "../hooks/useIdentitySnapshot";
import { unlockIdentity } from "../lib/crypto/vault";
import { useT } from "../i18n";

/**
 * Blocks chat until the E2EE identity is available in this tab.
 *
 * - Same-tab refresh: the sessionStorage cache opens the vault automatically.
 * - New tab / expired tab cache: the user re-enters the login password; it is
 *   used locally (PBKDF2) and never sent to the server.
 */
const IdentityUnlockModal = ({ authUser }) => {
  const snapshot = useIdentitySnapshot();
  const t = useT();
  const { logoutMutation, isPending: loggingOut } = useLogout();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [booted, setBooted] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setBooted(false);
    setPassword("");
    setError("");

    if (!authUser?._id) {
      setBooted(true);
      return () => {
        cancelled = true;
      };
    }

    (async () => {
      try {
        // No password yet: this only succeeds when the tab-scoped cache exists.
        await unlockIdentity(authUser._id);
      } catch (err) {
        if (err?.message !== "password-required" && err?.message !== "identity-locked") {
          console.error("E2EE identity restore failed:", err);
        }
      } finally {
        if (!cancelled) setBooted(true);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [authUser?._id]);

  if (!authUser || snapshot.unlocked || !booted) return null;

  const submit = async (event) => {
    event.preventDefault();
    if (!password) {
      setError(t("Enter your account password to unlock your encryption keys."));
      return;
    }
    setBusy(true);
    setError("");
    try {
      await unlockIdentity(authUser._id, password);
      setPassword("");
    } catch (err) {
      if (err?.message === "wrong-password") {
        setError(t("That password does not open your encryption keys."));
      } else if (err?.message === "Identity key fingerprint mismatch") {
        setError(t("The restored key backup failed its integrity check. Contact support."));
      } else {
        setError(t(err?.message || "Could not unlock encryption keys."));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-md rounded-2xl border border-base-300 bg-base-100 p-6 shadow-2xl">
        <div className="mb-4 flex items-center gap-3">
          <span className="flex size-11 items-center justify-center rounded-full bg-primary/15 text-primary">
            <KeyRoundIcon className="size-5" />
          </span>
          <div>
            <h2 className="text-lg font-bold">{t("Unlock encrypted chats")}</h2>
            <p className="text-sm opacity-70">{t("Your private keys are locked in this tab.")}</p>
          </div>
        </div>

        <p className="mb-4 text-sm opacity-70">
          {t("Enter your login password to decrypt your key backup locally. The password is never sent to the server.")}
        </p>

        <form onSubmit={submit} className="space-y-3">
          <input
            type="password"
            className="input input-bordered w-full"
            placeholder={t("Account password")}
            autoComplete="current-password"
            autoFocus
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            disabled={busy}
          />

          {error && (
            <div className="rounded-lg border border-error/30 bg-error/10 px-3 py-2 text-sm text-error">
              {error}
            </div>
          )}

          <button type="submit" className="btn btn-primary w-full" disabled={busy}>
            {busy ? <span className="loading loading-spinner loading-sm" /> : t("Unlock")}
          </button>
        </form>

        <button
          type="button"
          className="btn btn-ghost btn-sm mt-3 w-full gap-2"
          onClick={() => logoutMutation()}
          disabled={loggingOut || busy}
        >
          <LogOutIcon className="size-4" />
          {t("Log out instead")}
        </button>
      </div>
    </div>
  );
};

export default IdentityUnlockModal;
