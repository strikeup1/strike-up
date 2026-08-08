import { ICONS, FAQ_CATEGORIES } from "./defaults.js";

const MAX = {
  line: 300,
  short: 60,
  mid: 160,
  long: 1000,
  para: 4000
};

function stripControlChars(s) {
  // eslint-disable-next-line no-control-regex
  return String(s ?? "").replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "");
}

export function cleanText(value, max = MAX.mid) {
  const s = stripControlChars(value).replace(/\s+/g, " ").trim();
  return s.slice(0, max);
}

export function cleanMultiLine(value, max = MAX.para) {
  return stripControlChars(value).replace(/[ \t]+/g, " ").trim().slice(0, max);
}

export function cleanUrl(value) {
  const s = stripControlChars(value).trim().slice(0, 1000);
  if (/^https?:\/\/\S+/i.test(s)) return s;
  // Same-origin absolute path (e.g. "/downloads/strikeup-v1.2.0.apk")
  if (/^\/(?!\/)[^\s]*$/i.test(s) && !s.includes("..")) return s;
  return "";
}

export function cleanSocialUrl(value) {
  const s = stripControlChars(value).trim().slice(0, 1000);
  if (/^https?:\/\//i.test(s) || /^https:\/\//i.test(s)) return s;
  return "";
}

export function cleanIcon(value) {
  const s = stripControlChars(value).trim().toLowerCase();
  return ICONS.includes(s) ? s : "zap";
}

export function cleanCategory(value) {
  const s = stripControlChars(value).trim();
  return FAQ_CATEGORIES.includes(s) ? s : "General";
}

export function cleanEmail(value) {
  const s = cleanText(value, 120).toLowerCase();
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(s) ? s : "";
}

export function cleanPhone(value) {
  return cleanText(value, 30).replace(/[^\d+\-() ]/g, "");
}

export function cleanWhatsapp(value) {
  const s = cleanText(value, 20).replace(/[^\d]/g, "");
  return s.slice(0, 16);
}

export function sanitizeUsername(value) {
  const s = stripControlChars(value).trim().toLowerCase().slice(0, 64);
  if (!/^[a-z0-9._+@-]{3,64}$/.test(s)) return "";
  return s;
}

export function validatePassword(value) {
  return typeof value === "string" && value.length >= 8 && value.length <= 128;
}

export function cleanRole(value, allowOwner = true) {
  if (value === "editor" || value === "admin") return value;
  if (allowOwner && value === "owner") return "owner";
  return "";
}

function arr(value, max = 12) {
  return Array.isArray(value) ? value.slice(0, max) : [];
}

function linkRow(raw) {
  return {
    label: cleanText(raw?.label, 60),
    href: cleanText(raw?.href, 200)
  };
}

function iconItem(raw) {
  return {
    icon: cleanIcon(raw?.icon),
    title: cleanText(raw?.title, 60),
    description: cleanMultiLine(raw?.description, MAX.mid)
  };
}

function rankItem(raw) {
  return {
    tier: cleanText(raw?.tier, 6),
    label: cleanText(raw?.label, 40)
  };
}

function faqItem(raw) {
  return {
    q: cleanText(raw?.q, 200),
    a: cleanMultiLine(raw?.a, MAX.long),
    category: cleanCategory(raw?.category),
    published: raw?.published !== false
  };
}

function socialItem(raw) {
  return {
    label: cleanText(raw?.label, 60),
    url: cleanSocialUrl(raw?.url)
  };
}

function docItem(raw) {
  return {
    title: cleanText(raw?.title, 120),
    updated: cleanText(raw?.updated, 30),
    body: cleanMultiLine(raw?.body, 12000)
  };
}

function section(raw, keys) {
  const out = {};
  for (const [key, max] of keys) {
    out[key] = cleanText(raw?.[key], max);
  }
  return out;
}

export function sanitizeContent(raw) {
  if (!raw || typeof raw !== "object") raw = {};

  const clean = {};

  clean.site = {
    name: cleanText(raw.site?.name, MAX.short),
    tagline: cleanText(raw.site?.tagline, MAX.mid)
  };

  clean.banner = {
    enabled: raw.banner?.enabled !== false,
    text: cleanText(raw.banner?.text, MAX.mid)
  };

  clean.hero = {
    liveTag: cleanText(raw.hero?.liveTag, 20),
    headline: arr(raw.hero?.headline, 2).map((h) => cleanText(h, 80)),
    subtitle: cleanText(raw.hero?.subtitle, 240),
    ctaPrimary: cleanText(raw.hero?.ctaPrimary, 40),
    ctaSecondary: cleanText(raw.hero?.ctaSecondary, 40)
  };

  clean.trust = arr(raw.trust, 6).map((t) => cleanText(t, 100)).filter(Boolean);

  clean.steps = {
    ...section(raw.steps, [["eyebrow", 40], ["title", 120], ["subtitle", 240]]),
    items: arr(raw.steps?.items, 8).map(iconItem)
  };

  clean.features = {
    ...section(raw.features, [["eyebrow", 40], ["title", 120], ["subtitle", 240]]),
    items: arr(raw.features?.items, 12).map(iconItem)
  };

  clean.ranks = {
    ...section(raw.ranks, [["eyebrow", 40], ["title", 120], ["subtitle", 240]]),
    items: arr(raw.ranks?.items, 24).map(rankItem)
  };

  clean.wallet = {
    eyebrow: cleanText(raw.wallet?.eyebrow, 40),
    title: cleanText(raw.wallet?.title, 120),
    subtitle: cleanText(raw.wallet?.subtitle, 240),
    balance: cleanText(raw.wallet?.balance, 20),
    bullets: arr(raw.wallet?.bullets, 8).map((b) => cleanText(b, 160)).filter(Boolean),
    note: cleanText(raw.wallet?.note, 300)
  };

  clean.cta = {
    eyebrow: cleanText(raw.cta?.eyebrow, 40),
    title: cleanText(raw.cta?.title, 160),
    subtitle: cleanText(raw.cta?.subtitle, 240),
    buttonLabel: cleanText(raw.cta?.buttonLabel, 60),
    footnote: cleanText(raw.cta?.footnote, 200)
  };

  clean.footer = {
    tagline: cleanText(raw.footer?.tagline, 160),
    legal: cleanText(raw.footer?.legal, 200),
    columns: arr(raw.footer?.columns, 4).map((col) => ({
      title: cleanText(col?.title, 60),
      links: arr(col?.links, 8).map(linkRow)
    }))
  };

  clean.app = {
    version: cleanText(raw.app?.version, 30),
    changelog: cleanText(raw.app?.changelog, 300),
    showDownload: raw.app?.showDownload !== false
  };

  clean.faq = arr(raw.faq, 50).map(faqItem).filter((f) => f.q && f.a);

  clean.docs = {
    terms: docItem(raw.docs?.terms),
    privacy: docItem(raw.docs?.privacy)
  };

  clean.contact = {
    email: cleanEmail(raw.contact?.email),
    responseTime: cleanText(raw.contact?.responseTime, 120),
    phone: cleanPhone(raw.contact?.phone),
    whatsapp: cleanWhatsapp(raw.contact?.whatsapp),
    socials: arr(raw.contact?.socials, 8).map(socialItem).filter((s) => s.label && s.url)
  };

  return clean;
}

export function sanitizeLink(raw) {
  if (!raw || typeof raw !== "object") return null;
  const platform = cleanText(raw.platform, 40);
  const version = cleanText(raw.version, 40);
  const url = cleanUrl(raw.url);
  const note = cleanText(raw.note, 160);
  if (!platform || !url) return null;
  return {
    platform,
    version,
    url,
    note,
    active: raw.active !== false,
    primary: !!raw.primary,
    count: typeof raw.count === "number" && Number.isFinite(raw.count) ? Math.max(0, Math.floor(raw.count)) : 0
  };
}
