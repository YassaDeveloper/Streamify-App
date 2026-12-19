import jwt from "jsonwebtoken";
import User from "../models/User.js";
import { loadJwtKeyPair } from "../lib/crypto/keys.js";
import { toSafeUser } from "../controllers/auth.controller.js";

export const protectRoute = async (req, res, next) => {
  try {
    const token = req.cookies?.jwt;

    if (!token || typeof token !== "string") {
      return res.status(401).json({ message: "Unauthorized - No token provided" });
    }

    // Any JWT problem (bad signature, malformed, alg confusion, expired, ...)
    // is an authentication failure → 401, never a 500.
    let decoded;
    try {
      // RS256 (asymmetric): signature verified with the public key only.
      const { publicPem } = loadJwtKeyPair();
      decoded = jwt.verify(token, publicPem, { algorithms: ["RS256"] });
    } catch (error) {
      if (error?.name === "TokenExpiredError") {
        return res.status(401).json({ message: "Unauthorized - Session expired" });
      }
      return res.status(401).json({ message: "Unauthorized - Invalid token" });
    }

    if (
      !decoded ||
      typeof decoded !== "object" ||
      typeof decoded.userId !== "string" ||
      !/^[a-f0-9]{24}$/i.test(decoded.userId)
    ) {
      return res.status(401).json({ message: "Unauthorized - Invalid token" });
    }

    const user = await User.findById(decoded.userId).select("+password");
    if (!user) {
      return res.status(401).json({ message: "Unauthorized - User not found" });
    }

    // Sessions issued before the last logout / password change are revoked.
    if ((decoded.tv ?? 0) !== (user.tokenVersion ?? 0)) {
      return res.status(401).json({ message: "Unauthorized - Session is no longer valid" });
    }

    if (user.emailVerified === false) {
      return res.status(401).json({ message: "Unauthorized - Email not verified" });
    }

    // attach decrypted-at-rest stats but strip secrets downstream
    req.user = user;
    req.safeUser = toSafeUser(user);

    next();
  } catch (error) {
    console.log("Error in protectRoute middleware", error?.message || error);
    if (!res.headersSent) {
      res.status(500).json({ message: "Internal Server Error" });
    }
  }
};
