/**
 * Open (watch) a Stream channel, retrying transient failures such as a
 * dropped/reconnecting WebSocket after the tab slept. Permanent errors
 * (permissions, missing users) fail after the last attempt with the real
 * reason attached to the error so the UI can show it.
 */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function watchChannelSafely(client, channel, attempts = 3) {
  let lastError;
  for (let i = 0; i < attempts; i++) {
    try {
      if (client?.wsConnection && client.wsConnection.isHealthy === false) {
        // reconnect the socket before retrying
        await client.openConnection?.().catch(() => {});
      }
      return await channel.watch();
    } catch (error) {
      lastError = error;
      console.warn(`[chat] watch attempt ${i + 1}/${attempts} failed:`, error?.message || error);
      // 4xx other than rate-limit / timeout are not transient: stop early
      const status = error?.status || error?.response?.status;
      if (status && status >= 400 && status < 500 && status !== 429 && status !== 408) break;
      await sleep(500 * (i + 1));
    }
  }
  throw lastError;
}

/** Short, human-friendly reason extracted from a Stream error. */
export function chatErrorReason(error) {
  const msg = String(error?.message || "").replace(/^StreamChat error code \d+:\s*/i, "");
  return msg.slice(0, 140);
}
