import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { upsertStreamUser } from "../lib/stream.js";
import { generateAvatar } from "../lib/avatars.js";
import User from "../models/User.js";
import { sealField, openField, emailLookupHash } from "../lib/crypto/dbcrypto.js";
import { audit } from "../lib/audit.js";
import { loadJwtKeyPair } from "../lib/crypto/keys.js";
import { hasValidMailDomain } from "../lib/emailDomain.js";
import { sanitizeProfilePic } from "../lib/profilePic.js";
import { sendVerificationEmail, mailEnabled } from "../lib/mailer.js";
import { isString, isNonEmptyString, sha256Hex } from "../lib/validation.js";
import {
  createUnknownAccountLockout,
  LOGIN_LOCK_MESSAGE,
  LOGIN_LOCK_MS,
  LOGIN_MAX_ATTEMPTS,
} from "../lib/accountLockout.js";

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VERIFY_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const unknownAccountLockout = createUnknownAccountLockout();

// Watch tokens issued when no verification mail is sent (duplicate signup or
// resend for an unknown/verified address) are decoys: they live here, never on
// the real account, so the waiting-device poll cannot distinguish them from a
// fresh pending signup.
const DECOY_WATCH_MAX = 10_000;
const decoyWatches = new Map(); // sha256(watch token) -> expiresAt (ms)

function rememberDecoyWatch(hash, expires) {
  const t = Date.now();
  if (decoyWatches.size >= DECOY_WATCH_MAX) {
    for (const [key, exp] of decoyWatches) {
      if (exp <= t) decoyWatches.delete(key);
    }
    if (decoyWatches.size >= DECOY_WATCH_MAX) {
      const oldest = decoyWatches.keys().next().value;
      if (oldest !== undefined) decoyWatches.delete(oldest);
    }
  }
  decoyWatches.set(hash, expires.getTime());
}

function isDecoyWatch(hash) {
  const exp = decoyWatches.get(hash);
  if (exp === undefined) return false;
  if (exp <= Date.now()) {
    decoyWatches.delete(hash);
    return false;
  }
  return true;
}

/* -------------------------------------------------------------------------- */
/* Cookie / token helpers                                                      */
/* -------------------------------------------------------------------------- */

export function isTlsEnabled() {
  // Keep this identical to server.js TLS_ENABLED:
  //   always            → on (even in development)
  //   off               → never
  //   unset + production→ on
  const setting = process.env.TLS_ENABLED;
  return setting === "always" || (!setting && process.env.NODE_ENV === "production");
}

export function authCookieSettings() {
  return {
    maxAge: 7 * 24 * 60 * 60 * 1000,
    httpOnly: true, // JS cannot read it — mitigates XSS exfiltration
    sameSite: "strict", // CSRF hardening
    // Production always sets Secure (TLS terminates at the proxy there).
    secure: isTlsEnabled() || process.env.NODE_ENV === "production",
    path: "/",
  };
}

function signSessionToken(userId, tokenVersion = 0) {
  const { privatePem, kid } = loadJwtKeyPair();
  // RS256: asymmetric JWT signed with RSA-3072. tv invalidates old sessions.
  return jwt.sign({ userId, tv: tokenVersion ?? 0 }, privatePem, {
    algorithm: "RS256",
    keyid: kid,
    expiresIn: "7d",
  });
}

let dummyPasswordHash = null;
/** bcrypt hash used for unknown emails so response time does not leak accounts. */
function getDummyPasswordHash() {
  if (!dummyPasswordHash) {
    const cost = Number(process.env.BCRYPT_COST || 12);
    dummyPasswordHash = bcrypt.hashSync("streamify-timing-equalizer", cost);
  }
  return dummyPasswordHash;
}

function newVerificationToken() {
  const token = crypto.randomBytes(32).toString("hex");
  return {
    token,
    hash: sha256Hex(token),
    expires: new Date(Date.now() + VERIFY_TOKEN_TTL_MS),
  };
}

/** Cookie on the device that waits for verification done on another device. */
const WATCH_COOKIE = "verifyWatch";
function watchCookieSettings() {
  return {
    httpOnly: true,
    sameSite: "strict",
    secure: isTlsEnabled() || process.env.NODE_ENV === "production",
    path: "/api/auth",
  };
}
function setWatchCookie(res, token) {
  res.cookie(WATCH_COOKIE, token, { ...watchCookieSettings(), maxAge: VERIFY_TOKEN_TTL_MS });
}
function clearWatchCookie(res) {
  res.clearCookie(WATCH_COOKIE, watchCookieSettings());
}

/** Serialize a user for API responses — decrypts at-rest fields, strips secrets. */
export function toSafeUser(user) {
  const doc = user;
  const obj = {
    _id: doc._id?.toString?.() ?? doc._id,
    fullName: doc.fullName,
    email: doc.emailEnc ? openField("email", doc.emailEnc) : (doc.email || ""),
    bio: doc.bioEnc ? openField("bio", doc.bioEnc) : (doc.bio || ""),
    location: doc.locationEnc ? openField("location", doc.locationEnc) : (doc.location || ""),
    profilePic: doc.profilePic,
    nativeLanguage: doc.nativeLanguage,
    learningLanguage: doc.learningLanguage,
    isOnboarded: doc.isOnboarded,
    // Legacy accounts created before email verification existed count as verified.
    emailVerified: doc.emailVerified ?? true,
    emailNotifications: doc.emailNotifications !== false,
    isOnline: doc.isOnline,
    lastSeen: doc.lastSeen,
    notificationsViewedAt: doc.notificationsViewedAt,
    friends: doc.friends,
    publicKeys: doc.publicKeys ?? undefined,
    createdAt: doc.createdAt,
    updatedAt: doc.updatedAt,
  };
  // delete undefined entries so documents stay slim
  for (const k of Object.keys(obj)) if (obj[k] === undefined) delete obj[k];
  return obj;
}

/* -------------------------------------------------------------------------- */
/* Controllers                                                                 */
/* -------------------------------------------------------------------------- */

export async function signup(req, res) {
  const { email, password, fullName } = req.body || {};

  try {
    if (!isString(email) || !isString(password) || !isString(fullName)) {
      return res.status(400).json({ message: "All fields are required" });
    }

    const cleanName = fullName.trim();
    if (!cleanName || cleanName.length > 80) {
      return res.status(400).json({ message: "Full name is required (max 80 characters)" });
    }

    if (password.length < 6) {
      return res.status(400).json({ message: "Password must be at least 6 characters" });
    }
    if (password.length > 128) {
      return res.status(400).json({ message: "Password must be at most 128 characters" });
    }

    // password strength guard — force mixed content for weak-6 passwords
    if (!/[a-zA-Z]/.test(password) || !/[0-9]/.test(password)) {
      return res.status(400).json({
        message: "Password must contain at least one letter and one number",
      });
    }

    if (!EMAIL_REGEX.test(email) || email.length > 254) {
      return res.status(400).json({ message: "Invalid email format" });
    }

    const emailNorm = email.trim().toLowerCase();

    // The domain must really accept mail (has MX records). Run this before the
    // account lookup so an existing address on a dead domain behaves the same
    // as any other address on that domain.
    if (!(await hasValidMailDomain(emailNorm))) {
      return res.status(400).json({ message: "Invalid email domain" });
    }

    if (!mailEnabled()) {
      return res.status(503).json({
        message: "Email verification is not configured. Please try again later.",
      });
    }

    // Same status, body and watch cookie as a fresh signup. Never reveal
    // whether the address already exists; the real owner can use
    // resend-verification if they still need the link.
    const duplicateResponse = () => {
      const watch = newVerificationToken();
      rememberDecoyWatch(watch.hash, watch.expires);
      setWatchCookie(res, watch.token);
      return res.status(201).json({
        success: true,
        requiresVerification: true,
        message: "Account created. Check your email to verify your address.",
      });
    };

    const existingUser = await User.findOne({ emailHmac: emailLookupHash(emailNorm) });
    if (existingUser) {
      // Equalise the bcrypt cost paid by User.create() on the new-account path.
      await bcrypt.compare(password, getDummyPasswordHash());
      await audit("signup.duplicate", { meta: { emailHashed: false } });
      return duplicateResponse();
    }

    const idx = Math.floor(Math.random() * 100) + 1;
    const randomAvatar = generateAvatar(cleanName, idx);
    const verification = newVerificationToken();
    const watch = newVerificationToken();

    let newUser;
    try {
      newUser = await User.create({
        fullName: cleanName,
        password,
        emailHmac: emailLookupHash(emailNorm),
        emailEnc: sealField("email", emailNorm),
        emailVerified: false,
        emailVerifyTokenHash: verification.hash,
        emailVerifyExpires: verification.expires,
        verifyWatchHash: watch.hash,
        verifyWatchExpires: watch.expires,
        bioEnc: "",
        locationEnc: "",
        profilePic: randomAvatar,
      });
    } catch (error) {
      // Two concurrent signups for the same address: the unique index rejected
      // the second one. Answer exactly like any other duplicate signup.
      if (error?.code === 11000) {
        await audit("signup.duplicate", { meta: { emailHashed: false } });
        return duplicateResponse();
      }
      throw error;
    }

    // No session is issued until the email address is proven.
    const sent = await sendVerificationEmail(emailNorm, cleanName, verification.token);
    if (!sent) {
      await User.deleteOne({ _id: newUser._id });
      return res.status(503).json({
        message: "Could not send the verification email. Please try again later.",
      });
    }

    try {
      await audit("signup.pending", { actor: newUser._id.toString(), meta: {} });
    } catch { /* non-fatal */ }

    setWatchCookie(res, watch.token);
    return res.status(201).json({
      success: true,
      requiresVerification: true,
      message: "Account created. Check your email to verify your address.",
    });
  } catch (error) {
    console.log("Error in signup controller", error?.message || error);
    return res.status(500).json({ message: "Internal Server Error" });
  }
}

export async function verifyEmail(req, res) {
  try {
    const { token } = req.body || {};
    if (!isString(token, { min: 32, max: 128 }) || !/^[a-f0-9]+$/i.test(token)) {
      return res.status(400).json({ message: "Invalid or expired verification link" });
    }

    const user = await User.findOneAndUpdate(
      {
        emailVerifyTokenHash: sha256Hex(token),
        emailVerifyExpires: { $gt: new Date() },
      },
      {
        $set: {
          emailVerified: true,
          emailVerifyTokenHash: "",
          emailVerifyExpires: null,
          failedLoginAttempts: 0,
          lockUntil: null,
        },
        $inc: { tokenVersion: 1 },
      },
      { new: true, runValidators: true }
    ).select("+password");

    if (!user) {
      return res.status(400).json({ message: "Invalid or expired verification link" });
    }

    try {
      await upsertStreamUser({
        id: user._id.toString(),
        name: user.fullName,
        image: user.profilePic || "",
      });
    } catch { /* non-fatal */ }

    res.cookie("jwt", signSessionToken(user._id, user.tokenVersion ?? 0), authCookieSettings());

    try {
      await audit("signup.verified", { actor: user._id.toString(), meta: {} });
    } catch { /* non-fatal */ }

    return res.status(200).json({ success: true, user: toSafeUser(user) });
  } catch (error) {
    console.log("Error in verifyEmail controller", error?.message || error);
    return res.status(500).json({ message: "Internal Server Error" });
  }
}

/**
 * Polled by the device that started signup / resend, while the user opens
 * the email link on another device. Once the account is verified, this
 * device is signed in and the one-time watch token is cleared.
 */
export async function checkVerificationStatus(req, res) {
  try {
    const watchToken = req.cookies?.[WATCH_COOKIE];
    if (!isString(watchToken, { min: 32, max: 128 }) || !/^[a-f0-9]+$/i.test(watchToken)) {
      return res.status(200).json({ verified: false, expired: true });
    }

    const now = new Date();
    const watchHash = sha256Hex(watchToken);
    const user = await User.findOneAndUpdate(
      {
        verifyWatchHash: watchHash,
        verifyWatchExpires: { $gt: now },
        emailVerified: true,
      },
      {
        $set: {
          verifyWatchHash: "",
          verifyWatchExpires: null,
          isOnline: true,
          lastSeen: now,
        },
      },
      { new: true }
    );

    if (!user) {
      // Still waiting on an unverified account? Otherwise the watch is expired/used.
      const pending = await User.exists({
        verifyWatchHash: watchHash,
        verifyWatchExpires: { $gt: now },
      });
      if (!pending && !isDecoyWatch(watchHash)) {
        clearWatchCookie(res);
        return res.status(200).json({ verified: false, expired: true });
      }
      return res.status(200).json({ verified: false, expired: false });
    }

    clearWatchCookie(res);
    res.cookie("jwt", signSessionToken(user._id, user.tokenVersion ?? 0), authCookieSettings());

    try {
      await audit("signup.verified", { actor: user._id.toString(), meta: { via: "watching-device" } });
    } catch { /* non-fatal */ }

    return res.status(200).json({ verified: true, user: toSafeUser(user) });
  } catch (error) {
    console.log("Error in checkVerificationStatus controller", error?.message || error);
    return res.status(500).json({ message: "Internal Server Error" });
  }
}

export async function resendVerification(req, res) {
  try {
    const { email } = req.body || {};
    if (!isString(email) || email.length > 254 || !EMAIL_REGEX.test(email.trim())) {
      return res.status(400).json({ message: "Invalid email format" });
    }

    if (!mailEnabled()) {
      return res.status(503).json({
        message: "Email verification is not configured. Please try again later.",
      });
    }

    const emailNorm = email.trim().toLowerCase();
    const user = await User.findOne({ emailHmac: emailLookupHash(emailNorm) });
    // Always issued, so the response never reveals whether the account exists.
    const watch = newVerificationToken();

    // `emailVerified !== true` also matches legacy documents that predate the
    // field (Mongoose hydrates them as false, but the stored document has no
    // field, so a query for `emailVerified: false` would not match them).
    if (user && user.emailVerified !== true) {
      const verification = newVerificationToken();
      await User.updateOne(
        { _id: user._id, emailVerified: { $ne: true } },
        {
          $set: {
            emailVerifyTokenHash: verification.hash,
            emailVerifyExpires: verification.expires,
            verifyWatchHash: watch.hash,
            verifyWatchExpires: watch.expires,
          },
        }
      );
      await sendVerificationEmail(emailNorm, user.fullName, verification.token);
    } else {
      // Nothing was sent (unknown or already-verified address). Keep the watch
      // token as a decoy so the status poll behaves like a pending verification.
      rememberDecoyWatch(watch.hash, watch.expires);
    }

    // Generic answer: never reveals whether the account exists.
    setWatchCookie(res, watch.token);
    return res.status(200).json({
      success: true,
      message: "If that account exists and is not verified, a new link was sent.",
    });
  } catch (error) {
    console.log("Error in resendVerification controller", error?.message || error);
    return res.status(500).json({ message: "Internal Server Error" });
  }
}

export async function login(req, res) {
  try {
    const { email, password } = req.body || {};

    if (!isString(email) || !isString(password) || !email.trim() || !password) {
      return res.status(400).json({ message: "All fields are required" });
    }
    if (email.length > 254 || password.length > 128) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const emailNorm = email.trim().toLowerCase();
    const hmac = emailLookupHash(emailNorm);
    const user = await User.findOne({
      $or: [{ emailHmac: hmac }, { email: emailNorm }],
    }).select("+password");

    // Locked accounts are refused before any password work.
    if (user?.lockUntil && user.lockUntil.getTime() > Date.now()) {
      await audit("login.locked", { actor: user._id.toString(), meta: {} });
      return res.status(429).json({ message: LOGIN_LOCK_MESSAGE });
    }

    // Unknown addresses follow the same 5-failures → 15-minute lockout so the
    // 429 response can never be used to confirm that an account exists.
    if (!user && unknownAccountLockout.isLocked(hmac)) {
      await audit("login.locked", { meta: { reason: "unknown-email" } });
      return res.status(429).json({ message: LOGIN_LOCK_MESSAGE });
    }

    if (!user) {
      // Same bcrypt cost as a real check → no timing oracle for unknown emails.
      await bcrypt.compare(password, getDummyPasswordHash());
      unknownAccountLockout.recordFailure(hmac);
      await audit("login.failed", { meta: { reason: "unknown-email" } });
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const isPasswordCorrect = await user.matchPassword(password);
    if (!isPasswordCorrect) {
      const attempts = (user.failedLoginAttempts ?? 0) + 1;
      const lockUpdate =
        attempts >= LOGIN_MAX_ATTEMPTS
          ? { $set: { failedLoginAttempts: 0, lockUntil: new Date(Date.now() + LOGIN_LOCK_MS) } }
          : { $set: { failedLoginAttempts: attempts } };
      await User.updateOne({ _id: user._id }, lockUpdate);
      await audit("login.failed", { actor: user._id.toString(), meta: { reason: "bad-password" } });
      return res.status(401).json({ message: "Invalid email or password" }); // uniform
    }

    if (user.emailVerified === false) {
      await audit("login.unverified", { actor: user._id.toString(), meta: {} });
      return res.status(403).json({
        message: "Please verify your email before signing in.",
        code: "EMAIL_NOT_VERIFIED",
      });
    }

    const now = new Date();
    await User.updateOne(
      { _id: user._id },
      { $set: { isOnline: true, lastSeen: now, failedLoginAttempts: 0, lockUntil: null } }
    );
    user.isOnline = true;
    user.lastSeen = now;
    user.failedLoginAttempts = 0;
    user.lockUntil = null;

    const token = signSessionToken(user._id, user.tokenVersion ?? 0);
    res.cookie("jwt", token, authCookieSettings());

    try {
      await audit("login", { actor: user._id.toString(), meta: {} });
    } catch { /* non-fatal */ }

    return res.status(200).json({ success: true, user: toSafeUser(user) });
  } catch (error) {
    console.log("Error in login controller", error?.message || error);
    return res.status(500).json({ message: "Internal Server Error" });
  }
}

export async function logout(req, res) {
  try {
    if (req.user) {
      // Bumping tokenVersion revokes every outstanding JWT for this user.
      await User.updateOne(
        { _id: req.user._id },
        {
          $set: { isOnline: false, lastSeen: new Date() },
          $inc: { tokenVersion: 1 },
        }
      );
      await audit("logout", { actor: req.user._id.toString(), meta: {} });
    }
  } catch (error) {
    console.log("Error in logout:", error?.message || error);
  }
  const cookie = authCookieSettings();
  res.clearCookie("jwt", {
    httpOnly: cookie.httpOnly,
    sameSite: cookie.sameSite,
    secure: cookie.secure,
    path: cookie.path,
  });
  return res.status(200).json({ success: true, message: "Logout successful" });
}

export async function onboard(req, res) {
  try {
    const userId = req.user._id;
    const { fullName, bio, nativeLanguage, learningLanguage, location, profilePic } =
      req.body || {};

    const fieldsValid =
      isNonEmptyString(fullName, { max: 80 }) &&
      isNonEmptyString(bio, { max: 500 }) &&
      isNonEmptyString(nativeLanguage, { max: 50 }) &&
      isNonEmptyString(learningLanguage, { max: 50 }) &&
      isNonEmptyString(location, { max: 100 });

    if (!fieldsValid) {
      return res.status(400).json({
        message: "All fields are required",
        missingFields: [
          !isNonEmptyString(fullName, { max: 80 }) && "fullName",
          !isNonEmptyString(bio, { max: 500 }) && "bio",
          !isNonEmptyString(nativeLanguage, { max: 50 }) && "nativeLanguage",
          !isNonEmptyString(learningLanguage, { max: 50 }) && "learningLanguage",
          !isNonEmptyString(location, { max: 100 }) && "location",
        ].filter(Boolean),
      });
    }

    const update = {
      fullName: fullName.trim(),
      bioEnc: sealField("bio", bio.trim()),
      locationEnc: sealField("location", location.trim()),
      nativeLanguage: nativeLanguage.trim(),
      learningLanguage: learningLanguage.trim(),
      isOnboarded: true,
    };

    if (profilePic !== undefined) {
      const pic = sanitizeProfilePic(profilePic, req);
      if (!pic.ok) return res.status(400).json({ message: "Invalid profile picture" });
      update.profilePic = pic.value;
    }

    const updatedUser = await User.findByIdAndUpdate(userId, update, {
      new: true,
      runValidators: true,
    });

    if (!updatedUser) return res.status(404).json({ message: "User not found" });

    try {
      await upsertStreamUser({
        id: updatedUser._id.toString(),
        name: updatedUser.fullName,
        image: updatedUser.profilePic || "",
      });
      console.log(`Stream user updated after onboarding for ${updatedUser.fullName}`);
    } catch (streamError) {
      console.log("Error updating Stream user during onboarding:", streamError.message);
    }

    try {
      await audit("onboard", { actor: updatedUser._id.toString(), meta: {} });
    } catch { /* skip */ }

    return res.status(200).json({ success: true, user: toSafeUser(updatedUser) });
  } catch (error) {
    console.error("Onboarding error:", error?.message || error);
    return res.status(500).json({ message: "Internal Server Error" });
  }
}

export async function updateNotificationPrefs(req, res) {
  try {
    const { emailNotifications } = req.body || {};
    if (typeof emailNotifications !== "boolean") {
      return res.status(400).json({ message: "Nothing to update" });
    }
    await User.updateOne({ _id: req.user._id }, { $set: { emailNotifications } });
    const updated = await User.findById(req.user._id);
    return res.status(200).json({ success: true, user: toSafeUser(updated) });
  } catch (error) {
    console.error("Error updating notification prefs:", error?.message || error);
    return res.status(500).json({ message: "Internal Server Error" });
  }
}

export async function updateProfile(req, res) {
  try {
    const userId = req.user._id;
    const {
      fullName,
      bio,
      nativeLanguage,
      learningLanguage,
      location,
      profilePic,
      currentPassword,
      newPassword,
    } = req.body || {};

    // Strict type validation — objects/arrays are never coerced.
    if (fullName !== undefined && !isNonEmptyString(fullName, { max: 80 })) {
      return res.status(400).json({ message: "Invalid full name" });
    }
    if (bio !== undefined && !isString(bio, { max: 500 })) {
      return res.status(400).json({ message: "Invalid bio" });
    }
    if (location !== undefined && !isString(location, { max: 100 })) {
      return res.status(400).json({ message: "Invalid location" });
    }
    if (nativeLanguage !== undefined && !isNonEmptyString(nativeLanguage, { max: 50 })) {
      return res.status(400).json({ message: "Invalid native language" });
    }
    if (learningLanguage !== undefined && !isNonEmptyString(learningLanguage, { max: 50 })) {
      return res.status(400).json({ message: "Invalid learning language" });
    }
    if (profilePic !== undefined) {
      const pic = sanitizeProfilePic(profilePic, req);
      if (!pic.ok) return res.status(400).json({ message: "Invalid profile picture" });
      req.body.profilePic = pic.value;
    }
    if (currentPassword !== undefined && !isString(currentPassword, { max: 128 })) {
      return res.status(400).json({ message: "Current password is required" });
    }
    if (newPassword !== undefined && !isString(newPassword, { max: 128 })) {
      return res.status(400).json({ message: "Invalid new password" });
    }

    const user = await User.findById(userId).select("+password");
    if (!user) return res.status(404).json({ message: "User not found" });

    if (fullName !== undefined) user.fullName = fullName.trim();
    if (nativeLanguage !== undefined) user.nativeLanguage = nativeLanguage.trim();
    if (learningLanguage !== undefined) user.learningLanguage = learningLanguage.trim();

    // sensitive fields stay encrypted at rest
    if (bio !== undefined) user.bioEnc = sealField("bio", bio);
    if (location !== undefined) user.locationEnc = sealField("location", location);
    if (profilePic !== undefined) user.profilePic = req.body.profilePic;

    let passwordChanged = false;
    if (newPassword) {
      if (!currentPassword) {
        return res.status(400).json({ message: "Current password is required" });
      }
      if (newPassword.length < 6) {
        return res.status(400).json({ message: "Password must be at least 6 characters" });
      }
      if (!/[a-zA-Z]/.test(newPassword) || !/[0-9]/.test(newPassword)) {
        return res.status(400).json({
          message: "Password must contain at least one letter and one number",
        });
      }
      const isMatch = await user.matchPassword(currentPassword);
      if (!isMatch) {
        await audit("profile.password-change-failed", { actor: userId.toString(), meta: {} });
        return res.status(400).json({ message: "Current password is incorrect" });
      }
      user.password = newPassword;
      // Revoke all old sessions; a fresh cookie is issued below.
      user.tokenVersion = (user.tokenVersion ?? 0) + 1;
      passwordChanged = true;
    }

    await user.save();

    if (passwordChanged) {
      res.cookie("jwt", signSessionToken(user._id, user.tokenVersion ?? 0), authCookieSettings());
    }

    try {
      await upsertStreamUser({
        id: user._id.toString(),
        name: user.fullName,
        image: user.profilePic || "",
      });
    } catch (streamError) {
      console.log("Error updating Stream user:", streamError.message);
    }

    if (passwordChanged) {
      await audit("profile.password-changed", { actor: user._id.toString(), meta: {} });
    }
    await audit("profile.updated", { actor: user._id.toString(), meta: {} });

    const updatedUser = await User.findById(userId);
    return res.status(200).json({ success: true, user: toSafeUser(updatedUser) });
  } catch (error) {
    console.error("Error updating profile:", error?.message || error);
    return res.status(500).json({ message: "Internal Server Error" });
  }
}
