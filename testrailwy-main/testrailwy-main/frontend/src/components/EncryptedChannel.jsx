import { Channel, WithComponents } from "stream-chat-react";
import EncryptedAttachment from "./EncryptedAttachment.jsx";

/**
 * E2EE channel wrapper.
 *
 * Chat text is end-to-end encrypted by chatCrypto.js; attachments are encrypted
 * in the browser by attachments.js and only ciphertext reaches Stream's CDN.
 * This wrapper swaps the attachment renderer so encrypted files are decrypted
 * to blob URLs locally and never displayed as ciphertext.
 */
const ENCRYPTED_COMPONENTS = { Attachment: EncryptedAttachment };

const EncryptedChannel = ({ children, ...props }) => (
  <Channel {...props}>
    <WithComponents overrides={ENCRYPTED_COMPONENTS}>{children}</WithComponents>
  </Channel>
);

export default EncryptedChannel;
