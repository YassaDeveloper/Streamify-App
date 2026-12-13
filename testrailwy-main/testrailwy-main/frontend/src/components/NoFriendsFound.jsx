import { useT } from "../i18n";

const NoFriendsFound = () => {
  const t = useT();
  return (
    <div className="card bg-base-200 p-6 text-center">
      <h3 className="font-semibold text-lg mb-2">{t("No friends yet")}</h3>
      <p className="text-base-content opacity-70">
        {t("Connect with language partners below to start practicing together!")}
      </p>
    </div>
  );
};

export default NoFriendsFound;
