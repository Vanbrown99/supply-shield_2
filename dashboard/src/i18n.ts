import en from "../../backend/supply_shield/locales/en.json";
import fr from "../../backend/supply_shield/locales/fr.json";
import type { Lang, Reason } from "./types";

const CATALOGS: Record<Lang, Record<string, string>> = { fr, en };
export const LANGUAGES: Lang[] = ["fr", "en"];

let current: Lang = "fr";

export function setLang(lang: Lang): void {
  current = LANGUAGES.includes(lang) ? lang : "fr";
  document.documentElement.lang = current;
  localStorage.setItem("supply-shield.lang", current);
}

export function getLang(): Lang {
  return current;
}

export function initialLang(): Lang {
  const stored = localStorage.getItem("supply-shield.lang") as Lang | null;
  if (stored && LANGUAGES.includes(stored)) return stored;
  return navigator.language.toLowerCase().startsWith("en") ? "en" : "fr";
}

export function t(key: string, params: Record<string, string | number> = {}): string {
  const text = CATALOGS[current][key] ?? CATALOGS.en[key] ?? key;
  return text.replace(/\{(\w+)\}/g, (m, name: string) => (name in params ? String(params[name]) : m));
}

export function reasonText(r: Reason): string {
  const params = { ...r.params };
  if (typeof params.technique === "string") params.technique = t(`technique.${params.technique}`);
  return t(r.code, params);
}

export function formatDate(iso: string): string {
  return new Date(iso).toLocaleString(current === "fr" ? "fr-FR" : "en-GB");
}
