import { VideoIcon } from "lucide-react";
import { useT } from "../i18n";

function CallButton({ handleVideoCall }) {
  const t = useT();
  return (
    <button
      onClick={handleVideoCall}
      className="btn btn-success btn-sm btn-circle text-white absolute top-3 end-3 z-20 shadow-lg"
      title={t("Start video call")}
    >
      <VideoIcon className="size-5" />
    </button>
  );
}

export default CallButton;
