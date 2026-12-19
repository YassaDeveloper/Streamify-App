import { generateStreamToken, streamClient } from "../lib/stream.js";

export async function getStreamToken(req, res) {
  try {
    const token = generateStreamToken(req.user.id);
    if (!token) {
      return res.status(500).json({ message: "Could not create chat token" });
    }

    res.status(200).json({ token });
  } catch (error) {
    console.log("Error in getStreamToken controller:", error.message);
    res.status(500).json({ message: "Internal Server Error" });
  }
}

export async function getUnreadMessageCount(req, res) {
  try {
    const result = await streamClient.getUnreadCount(req.user.id);
    res.status(200).json({ count: result?.total_unread_count || 0 });
  } catch (error) {
    console.log("Error in getUnreadMessageCount controller:", error.message);
    // never break the UI over a counter
    res.status(200).json({ count: 0 });
  }
}
