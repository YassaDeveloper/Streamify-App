/**
 * ============================================================================
 *  Streamify — Uniform account lockout state
 * ============================================================================
 *  Real accounts persist failedLoginAttempts / lockUntil on the user document.
 *  Unknown addresses have no document, so without a mirror an attacker could
 *  tell existing accounts apart by observing the 5-failures -> 429 transition.
 *  This bounded in-memory map applies the exact same policy to unknown emails.
 * ============================================================================
 */

export const LOGIN_MAX_ATTEMPTS = 5;
export const LOGIN_LOCK_MS = 15 * 60 * 1000;
export const LOGIN_LOCK_MESSAGE = "Too many failed login attempts. Please try again later.";

/**
 * @param {object} [opts]
 * @param {number} [opts.maxEntries]  hard cap so unknown-email probes cannot grow memory unbounded
 * @param {number} [opts.maxAttempts] failures before lock (same as real accounts)
 * @param {number} [opts.lockMs]      lock duration (same as real accounts)
 * @param {() => number} [opts.now]   clock injection for tests
 */
export function createUnknownAccountLockout({
  maxEntries = 10_000,
  maxAttempts = LOGIN_MAX_ATTEMPTS,
  lockMs = LOGIN_LOCK_MS,
  now = Date.now,
} = {}) {
  const states = new Map(); // key -> { attempts, lockUntil }

  function liveState(key) {
    const state = states.get(key);
    if (!state) return null;
    if (state.lockUntil && state.lockUntil <= now()) {
      states.delete(key);
      return null;
    }
    return state;
  }

  function evictOldest() {
    const t = now();
    // Prefer removing entries that are unlocked or whose lock has expired.
    for (const [key, state] of states) {
      if (!state.lockUntil || state.lockUntil <= t) {
        states.delete(key);
        return;
      }
    }
    // Every entry is actively locked: drop the oldest insertion.
    const oldest = states.keys().next().value;
    if (oldest !== undefined) states.delete(oldest);
  }

  return {
    isLocked(key) {
      const state = liveState(key);
      return Boolean(state && state.lockUntil && state.lockUntil > now());
    },
    recordFailure(key) {
      const t = now();
      let state = liveState(key);
      if (!state) {
        if (states.size >= maxEntries) evictOldest();
        state = { attempts: 0, lockUntil: 0 };
        states.set(key, state);
      }
      state.attempts += 1;
      if (state.attempts >= maxAttempts) {
        state.attempts = 0;
        state.lockUntil = t + lockMs;
      }
    },
    size() {
      return states.size;
    },
  };
}
