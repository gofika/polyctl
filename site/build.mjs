// Builds dist/ for Workers Static Assets: the pages of src/ in every language
// of content/, the documentation of the repository, and the files of public/.
//
//     node build.mjs
//
// Files under assets/ get a hash of their content in the name, so browsers can
// keep them for good. The build fails on a missing text, a link that leads
// nowhere and a character the fonts do not have.
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, extname, join, relative } from "node:path";
import { docs, IMAGES } from "./src/docs.mjs";
import { home, missing, privacy } from "./src/home.mjs";
import { LANGUAGES, ORIGIN } from "./src/html.mjs";
import { FILES, parse, pieces, translations } from "./src/manual.mjs";

const SITE = import.meta.dirname;
const REPOSITORY = dirname(SITE);
const OUT = join(SITE, "dist");
const JUNK = /^(\.DS_Store|\._.*|Thumbs\.db|desktop\.ini)$/;
const problems = [];

// Texts: every language has the keys of the first.
const texts = Object.fromEntries(LANGUAGES.map((code) => [code, { code, ...JSON.parse(readFileSync(join(SITE, "content", `${code}.json`), "utf8")) }]));
const keys = Object.keys(texts[LANGUAGES[0]]).sort();
for (const code of LANGUAGES) {
  const own = Object.keys(texts[code]);
  for (const k of keys) if (!own.includes(k)) problems.push(`content/${code}.json: ${k} is missing`);
  for (const k of own) if (!keys.includes(k)) problems.push(`content/${code}.json: ${k} is not a text of the site`);
}

// Pages by address.
const english = texts[LANGUAGES[0]];
const manuals = LANGUAGES.map((code) => [code, ...docs(REPOSITORY, SITE, texts[code], texts, false)]);
const pages = new Map([
  ["/", home(english, texts, true)],
  ["/privacy/", privacy(english, texts, true)],
  ...LANGUAGES.flatMap((code) => [
    [`/${code}/`, home(texts[code], texts, false)],
    [`/${code}/privacy/`, privacy(texts[code], texts, false)],
  ]),
  ...docs(REPOSITORY, SITE, english, texts, true)[0],
  ...manuals.flatMap(([, manual]) => [...manual]),
]);

rmSync(OUT, { recursive: true, force: true });
cpSync(join(SITE, "public"), OUT, { recursive: true, filter: (path) => !JUNK.test(basename(path)) });
// The pictures the pages show; README.md has more on GitHub.
const shown = new Set([...pages.values()].flatMap((html) => Array.from(html.matchAll(/"\/assets\/docs\/([^"]+)"/g), (m) => m[1])));
for (const name of shown) cpSync(join(REPOSITORY, IMAGES, name), join(OUT, "assets", "docs", name));
for (const name of ["install.sh", "install.ps1"]) cpSync(join(REPOSITORY, name), join(OUT, name));
const write = (file, text) => {
  mkdirSync(dirname(join(OUT, file)), { recursive: true });
  writeFileSync(join(OUT, file), text);
};
for (const [address, html] of pages) write(`${address.slice(1)}index.html`, html);
write("404.html", missing(english, texts));
write("assets/site.css", readFileSync(join(SITE, "src", "fonts.css"), "utf8") + readFileSync(join(SITE, "public", "assets", "site.css"), "utf8"));

// Client scripts; language.js gets the texts of its strip.
const hints = Object.fromEntries(LANGUAGES.map((code) => [code, { lang: texts[code].lang, name: texts[code].name, text: texts[code].hint_text, go: texts[code].hint_go, close: texts[code].hint_close }]));
for (const name of readdirSync(join(SITE, "src", "client")))
  write(`assets/${name}`, readFileSync(join(SITE, "src", "client", name), "utf8").replace("HINTS = {}", `HINTS = ${JSON.stringify(hints)}`));

// What the search of the documentation reads.
for (const [code, , , index] of manuals) write(`assets/search-${code}.json`, JSON.stringify(index));

// The addresses without a language are copies of the English pages: only the pages under /en/ are listed.
const listed = [...pages.keys()].filter((a) => LANGUAGES.some((code) => a.startsWith(`/${code}/`)));
write("sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${listed.map((a) => `<url><loc>${ORIGIN}${a}</loc></url>`).join("\n")}\n</urlset>\n`);

// Links between pages, with their anchors.
const ids = new Map([...pages].map(([address, html]) => [address, new Set(Array.from(html.matchAll(/ id="([^"]+)"/g), (m) => m[1]))]));
for (const [address, html] of pages)
  for (const [, href] of html.matchAll(/<a [^>]*href="([^"]+)"/g)) {
    if (/^[a-z]+:/.test(href)) continue;
    const [path, anchor] = href.split("#");
    const target = path || address;
    if (!ids.has(target)) problems.push(`${address}: link to ${href}, which is no page`);
    else if (anchor && !ids.get(target).has(anchor)) problems.push(`${address}: link to ${href}, which has no such section`);
  }

// The Content-Security-Policy of _headers allows neither of these.
for (const [address, html] of pages) if (/<[^>]+ style=|<script(?![^>]* src=)|<[^>]+ on[a-z]+=/.test(html)) problems.push(`${address}: a style or script inside the page, which the Content-Security-Policy blocks`);

// The fonts hold only the characters of the texts (fonts.py).
const { atkinson, ...noto } = JSON.parse(readFileSync(join(SITE, "content", "characters.json"), "utf8"));
for (const code of LANGUAGES) {
  const has = (code === "vi" ? "" : atkinson) + (noto[code] ?? "");
  for (const [where, all, font] of [
    [`content/${code}.json`, Object.values(texts[code]), has],
    [code === "en" ? "docs/" : `content/docs/${code}/`, code === "en" ? FILES.flatMap(({ file }) => pieces(parse(REPOSITORY, file)).map((p) => p.text)) : [...translations(SITE, code).values()], `${has}\n${noto[`${code}-docs`] ?? ""}`],
  ]) {
    const own = new Set(font);
    const lacking = new Set([...all.join("")].filter((c) => !own.has(c)));
    if (lacking.size) problems.push(`the fonts of ${where} have no ${[...lacking].join("")}: run uv run --script fonts.py`);
  }
}

// Content hashes in the names under assets/, stylesheet last: it names the fonts.
const files = (dir) => readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(join(dir, e.name)) : [join(dir, e.name)]));
const rewritten = new Set([".html", ".css"]);
const renames = new Map();
const rewrite = (path) => {
  let text = readFileSync(path, "utf8");
  for (const [from, to] of renames) text = text.replaceAll(from, to);
  writeFileSync(path, text);
};
const assets = files(join(OUT, "assets")).sort((a, b) => (extname(a) === ".css") - (extname(b) === ".css"));
for (const path of assets) {
  if (extname(path) === ".css") rewrite(path);
  if (extname(path) === ".txt") continue;
  const hash = createHash("sha256").update(readFileSync(path)).digest("hex").slice(0, 10);
  const to = path.replace(/(\.[^.]+)$/, `.${hash}$1`);
  renameSync(path, to);
  renames.set(`/${relative(OUT, path)}`, `/${relative(OUT, to)}`);
}
for (const path of files(OUT)) if (extname(path) === ".html") rewrite(path);
for (const path of files(OUT))
  if (rewritten.has(extname(path)))
    for (const [ref] of readFileSync(path, "utf8").matchAll(/\/assets\/[^"')\s]+/g)) if (!existsSync(join(OUT, ref))) problems.push(`${relative(OUT, path)}: no file ${ref}`);

if (problems.length) {
  console.error([...new Set(problems)].map((p) => `error: ${p}`).join("\n"));
  process.exit(1);
}
const size = files(OUT).reduce((sum, path) => sum + statSync(path).size, 0);
console.log(`dist: ${pages.size + 1} pages, ${Math.round(size / 1024)} KB`);
const behind = manuals.filter(([, , missing]) => missing).map(([code, , missing]) => `${code} ${missing}`);
if (behind.length) console.log(`warning: texts of the documentation shown in English for want of a translation (docs-texts.mjs): ${behind.join(", ")}`);
