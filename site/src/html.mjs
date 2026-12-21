// Helpers and the frame every page shares.

export const ORIGIN = "https://polyctl.top";
export const REPO = "https://github.com/gofika/polyctl";

export const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);

/** A text for reading: names and flags with a hyphen stay on one line. */
export const prose = (s) => esc(s).replace(/x86-64|(?<![\w-])--[a-z][a-z-]+/g, '<span class="whole">$&</span>');

/** A heading: a Chinese one breaks at its punctuation, not inside a word. */
export const heading = (s) => esc(s).split(/(?<=[。，])/).map((part, i, all) => (all.length > 1 ? `<span class="part">${part}</span>` : part)).join("");

/** The languages of the site. The first is also served on the addresses without a language. */
export const LANGUAGES = ["en", "zh"];

const mark = `<svg class="mark" viewBox="104 82 304 348" aria-hidden="true"><path d="M256 98.5 392 177.2v157.6L256 413.5 120 334.8V177.2z" fill="none" stroke="var(--cyan)" stroke-width="27" stroke-linejoin="round"/><path d="m194 199.1 56.9 56.9-56.9 56.9-8.9-8.9 47.5-48-47.5-48z" fill="currentColor" stroke="currentColor" stroke-width="12" stroke-linejoin="round"/><rect x="256" y="292" width="78" height="28" rx="5" fill="var(--cyan)"/></svg>`;

/**
 * One page.
 *
 * texts: the texts of its language; all: the texts of every language.
 * path: the address below the language, "" or "privacy/". Pages in one language
 * only (the documentation, 404) give `address` instead, the whole address.
 */
export function page({ texts: t, all, path, address, bare = false, title, description, body, className = "", section = "", scripts = [], index = true }) {
  const translated = path !== undefined;
  const canonical = translated ? `/${t.code}/${path}` : address;
  const home = translated && !bare ? `/${t.code}/` : "/";
  const alternates = translated
    ? [...LANGUAGES.map((code) => [all[code].lang, `/${code}/${path}`]), ["x-default", `/${LANGUAGES[0]}/${path}`]]
        .map(([lang, href]) => `<link rel="alternate" hreflang="${lang}" href="${ORIGIN}${href}">`)
        .join("\n")
    : "";
  const languages = translated
    ? `<nav class="languages" aria-label="${esc(t.nav_language)}">${LANGUAGES.filter((code) => code !== t.code)
        .map((code) => `<a href="/${code}/${path}" hreflang="${all[code].lang}" lang="${all[code].lang}" data-language="${code}">${esc(all[code].name)}</a>`)
        .join("")}</nav>`
    : "";
  return `<!DOCTYPE html>
<html lang="${t.lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
${bare ? '<script src="/assets/chosen.js"></script>\n' : ""}<title>${esc(title)}</title>
<meta name="description" content="${esc(description)}">
${index ? `<link rel="canonical" href="${ORIGIN}${canonical}">` : '<meta name="robots" content="noindex">'}
${alternates}
<link rel="icon" href="/favicon.ico" sizes="16x16 32x32 48x48">
<link rel="icon" href="/assets/logo.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="theme-color" content="#0e264a">
<meta property="og:type" content="website">
<meta property="og:site_name" content="polyctl">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(description)}">
<meta property="og:url" content="${ORIGIN}${canonical}">
<meta property="og:image" content="${ORIGIN}/assets/share.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<link rel="preload" href="/assets/fonts/atkinson-hyperlegible-next-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/assets/site.css">
${scripts.map((s) => `<script src="/assets/${s}" defer></script>`).join("\n")}
</head>
<body class="${className}">
<a class="skip" href="#main">${esc(t.skip)}</a>
${translated ? '<script src="/assets/language.js"></script>\n' : ""}<header class="top">
<a class="brand" href="${home}">${mark}<span>polyctl</span></a>
<nav aria-label="${esc(t.nav_label)}">
<a href="${home}#install">${esc(t.nav_install)}</a>
<a href="/docs/"${section === "docs" ? ' aria-current="true"' : ""}>${esc(t.nav_docs)}</a>
<a href="${REPO}">GitHub</a>
</nav>
${languages}
</header>
${body}
<footer class="foot">
<nav aria-label="${esc(t.foot_label)}">
<a href="/docs/">${esc(t.foot_docs)}</a>
<a href="${REPO}">${esc(t.foot_source)}</a>
<a href="${REPO}/releases">${esc(t.foot_releases)}</a>
<a href="${REPO}/issues">${esc(t.foot_issues)}</a>
<a href="${translated ? `/${t.code}/privacy/` : "/privacy/"}">${esc(t.foot_privacy)}</a>
<a href="${REPO}/blob/main/LICENSE">${esc(t.foot_license)}</a>
</nav>
</footer>
</body>
</html>
`;
}

/** A command with a button that copies it. */
export function command(t, id, text) {
  return `<div class="command"><code id="${id}">${prose(text)}</code><button type="button" class="copy" data-copy="${id}" data-done="${esc(t.copied)}" aria-describedby="${id}">${esc(t.copy)}</button></div>`;
}
