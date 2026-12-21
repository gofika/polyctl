// The translations of the documentation (content/docs/<code>/<page>.json).
//
//     node docs-texts.mjs                       how many texts each language lacks
//     node docs-texts.mjs todo <dir> [code...]  writes what is lacking to <dir>/<code>/*.txt
//     node docs-texts.mjs take <dir>/<code>...  checks the translated files and keeps them
//     node docs-texts.mjs show <code> <page>    English and translation below each other
//     node docs-texts.mjs prune                 drops translations of texts that are gone
//
// A file of `todo` has a line "@@ <key>" before each English text, "@@ <key> comment"
// when it is a comment of an example. Its translation
// is the same file with the texts in the other language, saved as <name>.done.txt
// beside it.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { LANGUAGES } from "./src/html.mjs";
import { FILES, faults, parse, path, pieces, translations } from "./src/manual.mjs";

const SITE = import.meta.dirname;
const CHUNK = 9000; // Characters of English in one file of `todo`.
const others = LANGUAGES.slice(1);
const manual = FILES.map(({ file, page }) => ({ page, pieces: pieces(parse(dirname(SITE), file)) }));
// A text two pages share belongs to the first.
const owner = new Map();
for (const { page, pieces } of manual) for (const p of pieces) if (!owner.has(p.key)) owner.set(p.key, { ...p, page });

const read = (code, page) => (existsSync(path(SITE, code, page)) ? JSON.parse(readFileSync(path(SITE, code, page), "utf8")) : {});
/** Writes the translations of one page, in the order of the page. */
function write(code, page, texts) {
  const order = manual.find((m) => m.page === page).pieces.map((p) => p.key).filter((k) => owner.get(k).page === page && texts[k]);
  mkdirSync(dirname(path(SITE, code, page)), { recursive: true });
  writeFileSync(path(SITE, code, page), `${JSON.stringify(Object.fromEntries(order.map((k) => [k, texts[k]])), null, 1)}\n`);
}
const lacking = (code) => {
  const has = translations(SITE, code);
  return [...owner.values()].filter((p) => !has.has(p.key));
};
/** "@@ key" lines and the text after each. */
const blocks = (text) => new Map(text.split(/^@@ /m).slice(1).map((b) => [b.slice(0, b.indexOf("\n")).trim().split(" ")[0], b.slice(b.indexOf("\n") + 1).trim()]));

const [, , action = "count", ...rest] = process.argv;
if (action === "count") {
  for (const code of others) console.log(`${code}: ${lacking(code).length} of ${owner.size} texts are not translated`);
} else if (action === "todo") {
  const [dir, ...codes] = rest;
  for (const code of codes.length ? codes : others) {
    mkdirSync(join(dir, code), { recursive: true });
    const files = [];
    for (const p of lacking(code)) {
      const last = files.at(-1);
      if (!last || last.page !== p.page || last.size + p.text.length > CHUNK) files.push({ page: p.page, size: p.text.length, pieces: [p] });
      else (last.size += p.text.length), last.pieces.push(p);
    }
    files.forEach((f, i) => writeFileSync(join(dir, code, `${String(i + 1).padStart(2, "0")}-${f.page}.txt`), `${f.pieces.map((p) => `@@ ${p.key}${p.kind === "comment" ? " comment" : ""}\n${p.text}`).join("\n\n")}\n`));
    console.log(`${code}: ${files.length} files`);
  }
} else if (action === "take") {
  let bad = 0;
  for (const given of rest) {
    const files = given.endsWith(".done.txt") ? [given] : readdirSync(given).filter((n) => n.endsWith(".done.txt")).sort().map((n) => join(given, n));
    if (!files.length) console.log(`${given}: no .done.txt files`);
    for (const file of files) {
      const code = basename(dirname(file));
      if (!others.includes(code)) throw new Error(`${file}: ${code} is no language of the site`);
      const asked = blocks(readFileSync(file.replace(/\.done\.txt$/, ".txt"), "utf8"));
      const done = blocks(readFileSync(file, "utf8"));
      const good = {};
      const wrong = [];
      for (const k of asked.keys()) {
        if (!owner.has(k)) continue; // Changed since `todo`.
        const text = done.get(k);
        const found = text === undefined ? ["has no translation"] : faults(owner.get(k), text);
        if (found.length) wrong.push(`  @@ ${k}: ${found.join("; ")}`);
        else (good[owner.get(k).page] ??= {})[k] = text;
      }
      for (const [page, texts] of Object.entries(good)) write(code, page, { ...read(code, page), ...texts });
      if (wrong.length) console.log(`${file}\n${wrong.join("\n")}`);
      bad += wrong.length;
    }
  }
  console.log(bad ? `${bad} texts are wrong; the others are kept` : "all texts are right");
  process.exitCode = bad ? 1 : 0;
} else if (action === "show") {
  const [code, page] = rest;
  const has = translations(SITE, code);
  for (const p of manual.find((m) => m.page === page).pieces) console.log(`@@ ${p.key}\n${p.text}\n${has.get(p.key) ?? "(not translated)"}\n`);
} else if (action === "prune") {
  for (const code of others) for (const { page } of FILES) if (existsSync(path(SITE, code, page))) write(code, page, read(code, page));
} else {
  console.error(`error: ${action} is none of count, todo, take, show, prune`);
  process.exitCode = 2;
}
