import { useEffect, useState } from "react";
import { useParams } from "react-router";
import useAuthUser from "../hooks/useAuthUser";
import useIdentitySnapshot from "../hooks/useIdentitySnapshot";
import useOnlineStatus from "../hooks/useOnlineStatus";
import { useQuery } from "@tanstack/react-query";
import { getStreamToken } from "../lib/api";

import {
  Chat,
  MessageInput,
  MessageList,
  Thread,
  Window,
} from "stream-chat-react";
import { StreamChat } from "stream-chat";
import toast from "react-hot-toast";

import ChatLoader from "../components/ChatLoader";
import EncryptedChannel from "../components/EncryptedChannel.jsx";
import CallButton from "../components/CallButton";
import CustomChannelHeader from "../components/CustomChannelHeader";
import { useT } from "../i18n";
import { getStreamI18n } from "../i18n/streamI18n";
import ReadStatusBar from "../components/ReadStatusBar";
import { watchChannelSafely } from "../lib/watchChannel";
import {
  installMessagingCrypto,
  ensureChannelReady,
  publishMediaKeys,
} from "../lib/crypto/chatCrypto";
import {
  installMediaSecurity,
  ensureCallKey,
  attachCallKeyToWorker,
  setActiveCallId,
} from "../lib/crypto/media";

const STREAM_API_KEY = import.meta.env.VITE_STREAM_API_KEY;

// E2EE media security hooks into every WebRTC peer connection from the start
installMediaSecurity();

const ChatPage = () => {
  const { id: targetUserId } = useParams();
  const t = useT();

  const [chatClient, setChatClient] = useState(null);
  const [channel, setChannel] = useState(null);
  const [loading, setLoading] = useState(true);
  const [initError, setInitError] = useState("");
  const [keyIssue, setKeyIssue] = useState("");

  const { authUser } = useAuthUser();
  const identity = useIdentitySnapshot();
  const { onlineUserIds, onlineUsersMap } = useOnlineStatus();

  const { data: tokenData } = useQuery({
    queryKey: ["streamToken"],
    queryFn: getStreamToken,
    enabled: !!authUser,
    staleTime: Infinity,
  });

  useEffect(() => {
    const initChat = async () => {
      if (!tokenData?.token || !authUser || !targetUserId || !identity.unlocked) return;

      setInitError("");
      setKeyIssue("");
      const client = StreamChat.getInstance(STREAM_API_KEY);
      // E2EE engine: patches the funnel seams once per client (idempotent)
      installMessagingCrypto(client);
      setChatClient(client);

      try {
        if (client.user?.id !== authUser._id) {
          if (client.user) {
            await client.disconnectUser();
          }
          await client.connectUser(
            {
              id: authUser._id,
              name: authUser.fullName,
              image: authUser.profilePic,
            },
            tokenData.token
          );
        }

        const channelId = [authUser._id, targetUserId].sort().join("-");

        const currChannel = client.channel("messaging", channelId, {
          members: [authUser._id, targetUserId],
        });

        if (!currChannel.initialized) {
          await watchChannelSafely(client, currChannel);
        }
        currChannel.markRead().catch(() => {});

        // The chat opens immediately even if key provisioning hits a transient
        // error. Sending stays fail-closed until the key is available.
        setChannel(currChannel);
        const ready = await ensureChannelReady(currChannel);
        if (!ready.ready) {
          setKeyIssue(ready.reason || t("Encryption key is not ready yet."));
        }
      } catch (error) {
        console.error("Error initializing chat:", error);
        setInitError(t("Could not open this chat. Check your connection and try again."));
      } finally {
        setLoading(false);
      }
    };

    initChat();
  }, [tokenData?.token, authUser, targetUserId, identity.unlocked]);

  const handleVideoCall = async () => {
    if (!channel) return;
    try {
      const suffix = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;
      const callId = `${channel.id}-${suffix}`;
      const callUrl = `${window.location.origin}/call/${callId}`;

      // Per-call media session key, exchanged INSIDE the E2EE chat channel —
      // it never travels to any server in plaintext.
      const mediaKey = ensureCallKey(callId);
      setActiveCallId(callId);
      await attachCallKeyToWorker(callId).catch(() => {});
      await publishMediaKeys(channel, { [callId]: mediaKey }).catch(() => {});

      await channel.sendMessage({
        text: `I've started a video call. Join me here: ${callUrl}`,
      });

      toast.success(t("Video call link sent successfully!"));
    } catch (error) {
      console.error("Could not start encrypted call:", error);
      toast.error(t("Could not start the call. Please try again."));
    }
  };

  const retryEncryptionKeys = async () => {
    if (!channel) return;
    setKeyIssue("");
    const ready = await ensureChannelReady(channel);
    if (!ready.ready) setKeyIssue(ready.reason || t("Encryption key is not ready yet."));
  };

  if (loading) return <ChatLoader />;

  if (initError) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center">
        <p className="text-base font-medium">{initError}</p>
        <button type="button" className="btn btn-primary btn-sm" onClick={() => window.location.reload()}>
          {t("Retry")}
        </button>
      </div>
    );
  }

  if (!chatClient || !channel) return <ChatLoader />;

  return (
    <div className="h-full chat-fit min-h-0">
      <div className="h-full w-full relative">
        <Chat client={chatClient} i18nInstance={getStreamI18n(t.lang)}>
          <EncryptedChannel channel={channel}>
            <div className="h-full w-full relative">
              <CallButton handleVideoCall={handleVideoCall} />
              <Window>
                <CustomChannelHeader userId={targetUserId} onlineUserIds={onlineUserIds} onlineUsersMap={onlineUsersMap} />
                <MessageList />
                <ReadStatusBar />
                {keyIssue && (
                  <div className="flex flex-wrap items-center justify-center gap-2 border-t border-warning/30 bg-warning/15 px-4 py-2 text-xs text-warning">
                    <span>{t("Encrypted chat key is not ready — sending is disabled.")}</span>
                    <button type="button" className="btn btn-warning btn-xs" onClick={retryEncryptionKeys}>
                      {t("Retry")}
                    </button>
                  </div>
                )}
                <MessageInput focus disabled={Boolean(keyIssue)} />
              </Window>
            </div>
            <Thread />
          </EncryptedChannel>
        </Chat>
      </div>
    </div>
  );
};
export default ChatPage;
