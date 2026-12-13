import { CheckIcon, LanguagesIcon } from "lucide-react";
import { useLangStore, useT } from "../i18n";

const OPTIONS = [
  { code: "ar", label: "العربية" },
  { code: "en", label: "English" },
];

const LanguageSwitcher = () => {
  const t = useT();
  const { lang, setLang } = useLangStore();

  const choose = (code) => {
    setLang(code);
    // close the focus-based dropdown
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  };

  return (
    <div className="dropdown dropdown-end">
      <button
        tabIndex={0}
        className="btn btn-ghost btn-circle"
        title={t("Language")}
        aria-label={t("Language")}
      >
        <LanguagesIcon className="size-5" />
      </button>
      <ul
        tabIndex={0}
        className="dropdown-content mt-2 p-1 shadow-2xl bg-base-200 rounded-2xl w-44 border border-base-content/10 z-50"
      >
        {OPTIONS.map((o) => (
          <li key={o.code}>
            <button
              type="button"
              onClick={() => choose(o.code)}
              className={`w-full px-4 py-3 rounded-xl flex items-center gap-3 transition-colors ${
                lang === o.code ? "bg-primary/10 text-primary" : "hover:bg-base-content/5"
              }`}
            >
              <span className="text-sm font-medium">{o.label}</span>
              {lang === o.code && <CheckIcon className="size-4 ms-auto" />}
            </button>
          </li>
        ))}
      </ul>
    </div>
  );
};

export default LanguageSwitcher;
