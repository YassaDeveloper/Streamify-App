import { LoaderIcon } from "lucide-react";
import { useT } from "../i18n";

function ChatLoader() {
  const t = useT();
  return (
    <div className="h-full min-h-[50vh] flex flex-col items-center justify-center p-4">
      <LoaderIcon className="animate-spin size-10 text-primary" />
      <p className="mt-4 text-center text-lg font-mono">{t("Connecting to chat...")}</p>
    </div>
  );
}

export default ChatLoader;
