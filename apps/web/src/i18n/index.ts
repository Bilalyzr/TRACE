import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import en from './en.json';
import ta from './ta.json';

const savedLang =
  typeof window !== 'undefined' ? window.localStorage.getItem('trace_lang') || 'en' : 'en';
const initialLang = savedLang === 'ta' ? 'ta' : 'en';

if (typeof document !== 'undefined') {
  document.documentElement.lang = initialLang;
}

void i18n.use(initReactI18next).init({
  resources: {
    en: { translation: en },
    ta: { translation: ta },
  },
  lng: initialLang,
  fallbackLng: 'en',
  interpolation: {
    escapeValue: false,
  },
});

export function setAppLanguage(lang: 'en' | 'ta'): void {
  void i18n.changeLanguage(lang);
  if (typeof window !== 'undefined') {
    window.localStorage.setItem('trace_lang', lang);
    document.documentElement.lang = lang;
  }
}

export default i18n;
