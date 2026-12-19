import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import toast from "react-hot-toast";
import { ShipWheelIcon } from "lucide-react";

import {
  checkVerificationStatus,
  clearVerifyWatch,
  getVerifyWatch,
  resendVerification,
  saveVerifyWatch,
  verifyEmail,
} from "../lib/api";
import LanguageSwitcher from "../components/LanguageSwitcher";
import { useT } from "../i18n";

const POLL_INTERVAL_MS = 4000;

const VerifyEmailPage = () => {
  const t = useT();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token") || "";
  const [status, setStatus] = useState(token ? "verifying" : "idle");
  const [error, setError] = useState("");
  const [email, setEmail] = useState("");
  const [sending, setSending] = useState(false);
  const [watchToken, setWatchToken] = useState(() => (token ? "" : getVerifyWatch()));
  const started = useRef(false);
  const tRef = useRef(t);
  tRef.current = t;

  // The link was opened on this device: verify, sign in, and go on.
  useEffect(() => {
    if (!token || started.current) return;
    started.current = true;
    let cancelled = false;

    (async () => {
      try {
        const data = await verifyEmail(token);
        if (cancelled) return;
        clearVerifyWatch();
        queryClient.setQueryData(["authUser"], { success: true, user: data.user });
        queryClient.invalidateQueries({ queryKey: ["authUser"] });
        toast.success(tRef.current("Email verified successfully"));
        navigate(data.user?.isOnboarded ? "/" : "/onboarding", { replace: true });
      } catch (err) {
        if (cancelled) return;
        setStatus("error");
        setError(
          err?.response?.data?.message || tRef.current("Verification failed or the link expired")
        );
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [token, navigate, queryClient]);

  // This device started signup / resend: wait until the account is verified
  // (possibly from another device), then sign in here and continue.
  useEffect(() => {
    if (token || !watchToken) return;
    let cancelled = false;
    let inFlight = false;

    const check = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const data = await checkVerificationStatus(watchToken);
        if (cancelled) return;
        if (data?.verified && data.user) {
          clearVerifyWatch();
          setWatchToken("");
          queryClient.setQueryData(["authUser"], { success: true, user: data.user });
          queryClient.invalidateQueries({ queryKey: ["authUser"] });
          toast.success(tRef.current("Email verified successfully"));
          navigate(data.user.isOnboarded ? "/" : "/onboarding", { replace: true });
        }
      } catch {
        /* network hiccup — keep waiting and try again */
      } finally {
        inFlight = false;
      }
    };

    check();
    const timer = setInterval(check, POLL_INTERVAL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [token, watchToken, navigate, queryClient]);

  const handleResend = async (e) => {
    e.preventDefault();
    if (!email.trim()) return;
    setSending(true);
    try {
      const data = await resendVerification(email.trim());
      toast.success(
        data?.message || t("If that account exists and is not verified, a new link was sent.")
      );
      if (data?.watchToken) {
        saveVerifyWatch(data.watchToken);
        setWatchToken(data.watchToken);
      }
    } catch (err) {
      toast.error(err?.response?.data?.message || t("Could not resend the email"));
    } finally {
      setSending(false);
    }
  };

  return (
    <div
      className="h-screen flex items-center justify-center p-4 sm:p-6 md:p-8"
      data-theme="forest"
    >
      <div className="fixed top-3 end-3 z-50">
        <LanguageSwitcher />
      </div>
      <div className="border border-primary/25 w-full max-w-md bg-base-100 rounded-xl shadow-lg p-6 sm:p-8 space-y-5">
        <div className="flex items-center gap-2">
          <ShipWheelIcon className="size-9 text-primary" />
          <span className="text-3xl font-bold font-mono bg-clip-text text-transparent bg-gradient-to-r from-primary to-secondary tracking-wider">
            Streamify
          </span>
        </div>

        <h2 className="text-xl font-semibold">{t("Verify your email")}</h2>

        {status === "verifying" && (
          <p className="text-sm opacity-80 flex items-center gap-2">
            <span className="loading loading-spinner loading-sm" />
            {t("Verifying your email...")}
          </p>
        )}

        {status === "error" && (
          <div className="alert alert-error">
            <span>{error}</span>
          </div>
        )}

        {status !== "verifying" && (
          <>
            <p className="text-sm opacity-80">
              {t(
                "We sent you a verification link. Open the link in your email to activate your account. The link is valid for 24 hours."
              )}
            </p>

            {watchToken && (
              <p className="text-sm opacity-80 flex items-center gap-2">
                <span className="loading loading-spinner loading-sm" />
                {t("Waiting for verification... This page will continue automatically once it is done.")}
              </p>
            )}

            <form onSubmit={handleResend} className="space-y-3">
              <div className="form-control w-full">
                <label className="label">
                  <span className="label-text">{t("Email")}</span>
                </label>
                <input
                  type="email"
                  placeholder="john@gmail.com"
                  className="input input-bordered w-full"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
              <button type="submit" className="btn btn-primary w-full" disabled={sending}>
                {sending ? (
                  <>
                    <span className="loading loading-spinner loading-xs"></span>
                    {t("Sending...")}
                  </>
                ) : (
                  t("Resend verification email")
                )}
              </button>
            </form>
          </>
        )}

        <div className="text-center">
          <p className="text-sm">
            <Link to="/login" className="text-primary hover:underline">
              {t("Back to sign in")}
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
};

export default VerifyEmailPage;
