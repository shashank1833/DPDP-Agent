import i18n from "i18next";
import { initReactI18next } from "react-i18next";

void i18n.use(initReactI18next).init({
  lng: "en",
  fallbackLng: "en",
  resources: {
    en: { translation: { "brand.name": "DPDP Fixer", "notice.legal": "DPDP Fixer gives practical help, not legal advice." } },
  },
  interpolation: { escapeValue: false },
});

export default i18n;
