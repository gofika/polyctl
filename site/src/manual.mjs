// The texts of the documentation: README.md and docs/*.md of the repository,
// taken apart into the pieces a translation has one entry for each: a
// paragraph, a heading, an item of a list, a cell of a table, a comment in an
// example. The commands and the outputs themselves are never translated.
//
// content/docs/<code>/<page>.json maps the key of a piece, a hash of its
// English text, to the translation. A piece whose English changed has another
// key: the page shows the English text there until it is translated again
// (docs-texts.mjs).
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import MarkdownIt from "markdown-it";

// Group -> file and page of each, in the order of the menu. The name of a page in
// the menu is the text docs_<page>, or `platform`. A file under docs/ that is not
// here is linked to on GitHub.
export const PAGES = [
  ["docs_guide", [
    { file: "README.md", page: "overview" },
    { file: "docs/commands.md", page: "commands" },
    { file: "docs/accounts.md", page: "accounts" },
    { file: "docs/configuration.md", page: "configuration" },
    { file: "docs/interactive.md", page: "interactive" },
    { file: "docs/instances.md", page: "instances" },
    { file: "docs/faq.md", page: "faq" },
  ]],
  ["docs_platforms", [
    { file: "docs/platforms/cf.md", page: "cf", platform: "Cloudflare" },
    { file: "docs/platforms/aws.md", page: "aws", platform: "AWS" },
    { file: "docs/platforms/gcp.md", page: "gcp", platform: "Google Cloud" },
    { file: "docs/platforms/aliyun.md", page: "aliyun" },
    { file: "docs/platforms/namecom.md", page: "namecom", platform: "name.com" },
    { file: "docs/platforms/godaddy.md", page: "godaddy", platform: "GoDaddy" },
    { file: "docs/platforms/spaceship.md", page: "spaceship", platform: "Spaceship" },
  ]],
];
export const FILES = PAGES.flatMap(([, files]) => files);

export const markdown = new MarkdownIt({ html: false });

// README.md introduces polyctl on GitHub, which the home page does here. The
// overview of the documentation has the sections of it that help someone get
// on, in this order; the first is only its table of tasks.
const OVERVIEW = ["What it does", "Install", "Quick start", "Before you point it at production", "Documentation"];

/** The tokens of README.md as the overview of the documentation. */
function overview(tokens) {
  const starts = tokens.flatMap((token, i) => (token.type === "heading_open" && token.tag === "h2" ? [i] : []));
  const sections = new Map(starts.map((at, i) => [tokens[at + 1].content, tokens.slice(at, starts[i + 1])]));
  for (const name of OVERVIEW) if (!sections.has(name)) throw new Error(`README.md: no section "${name}"`);
  // Above the sections: the title and the paragraph that says what polyctl is.
  const says = tokens.findIndex((token) => token.type === "inline" && token.content.startsWith("`polyctl` is "));
  if (says < 0 || says > starts[0]) throw new Error("README.md: no paragraph that says what polyctl is");
  const [tasks, ...others] = OVERVIEW.map((name) => sections.get(name));
  const examples = tasks.findIndex((token) => token.type === "heading_open" && token.tag === "h3");
  return [...tokens.slice(0, 3), ...tokens.slice(says - 1, says + 2), ...tasks.slice(0, examples < 0 ? undefined : examples), ...others.flat()];
}

/** The tokens of a file as the site shows it. */
export function parse(root, file) {
  const tokens = markdown.parse(readFileSync(join(root, file), "utf8"), {});
  return file === "README.md" ? overview(tokens) : tokens;
}

const key = (text) => createHash("sha256").update(text).digest("hex").slice(0, 12);
const flat = (text) => text.replace(/\s+/g, " ").trim();
/** Whether there is a word to translate beside the names in `code` and the addresses of links. */
const worded = (text) => /\p{L}{2}/u.test(text.replace(/`[^`]*`/g, "").replace(/\]\([^)]*\)/g, "]"));

const COMMENTED = /^(sh|bash|powershell|yaml|cron)$/;
/** An example as [code, comment] of each line; the comment is "" without one. */
export function lines(token) {
  const all = token.content.replace(/\n$/, "").split("\n");
  if (!COMMENTED.test(token.info.trim())) return all.map((line) => [line, ""]);
  return all.map((line) => {
    const at = line.search(/(?<=^|\s)#(\s|$)/);
    return at < 0 ? [line, ""] : [line.slice(0, at), line.slice(at)];
  });
}
/** Comments of whole lines below each other are one text: [first line, number of lines, text]. */
function comments(token) {
  const out = [];
  lines(token).forEach(([code, comment], i) => {
    const text = comment.replace(/^#\s?/, "");
    if (!worded(text)) return;
    const last = out.at(-1);
    if (last && last.whole && !code.trim() && last.at + last.count === i) {
      last.count++;
      last.text += `\n${text}`;
    } else out.push({ at: i, count: 1, whole: !code.trim(), text });
  });
  return out;
}

/** The pieces of a file: [{ key, text, kind }], each text once. */
export function pieces(tokens) {
  const out = new Map();
  const add = (text, kind) => out.set(key(text), { key: key(text), text, kind });
  for (const token of tokens) {
    if (token.type === "inline" && worded(token.content)) add(flat(token.content), "text");
    if (token.type === "fence") for (const c of comments(token)) add(c.text, "comment");
  }
  return [...out.values()];
}

/** Puts the translations into the tokens. Returns how many pieces have none. */
export function translate(tokens, texts) {
  let missing = 0;
  tokens.forEach((token, i) => {
    if (token.type === "inline" && worded(token.content)) {
      const text = texts.get(key(flat(token.content)));
      if (text) {
        token.content = text;
        token.children = markdown.parseInline(text, {})[0].children;
      } else {
        missing++;
        tokens[i - 1].attrSet("lang", "en");
      }
    }
    if (token.type === "fence") {
      const all = lines(token);
      for (const c of comments(token)) {
        const text = texts.get(key(c.text));
        if (!text) missing++;
        else text.split("\n").forEach((line, n) => (all[c.at + n] = [all[c.at + n][0], `# ${line}`]));
      }
      token.lines = all;
    }
  });
  return missing;
}

const directory = (site, code) => join(site, "content", "docs", code);
export const path = (site, code, page) => join(directory(site, code), `${page}.json`);

/** Every translation of a language, whichever page it was made for. */
export function translations(site, code) {
  const dir = directory(site, code);
  const names = existsSync(dir) ? readdirSync(dir).filter((name) => name.endsWith(".json")) : [];
  return new Map(names.flatMap((name) => Object.entries(JSON.parse(readFileSync(join(dir, name), "utf8")))));
}

/** What a translation did to the names, links and marks of its English text: one line for each fault. */
export function faults(piece, text) {
  const out = [];
  if (!text.trim()) return ["is empty"];
  if (piece.kind === "comment") {
    const [a, b] = [piece.text, text].map((t) => t.split("\n").length);
    if (a !== b) out.push(`has ${b} lines instead of ${a}`);
    return out;
  }
  if (text.includes("\n")) out.push("has a line break");
  const read = (source) => {
    const found = { code: [], link: [], image: [], strong: 0, em: 0, plain: "" };
    const walk = (children) => {
      for (const c of children) {
        if (c.type === "code_inline") found.code.push(c.content);
        if (c.type === "link_open") found.link.push(c.attrGet("href"));
        if (c.type === "image") found.image.push(c.attrGet("src"));
        if (c.type === "strong_open") found.strong++;
        if (c.type === "em_open") found.em++;
        if (c.type === "text") found.plain += c.content;
      }
    };
    walk(markdown.parseInline(source, {})[0].children);
    return found;
  };
  const [english, own] = [read(piece.text), read(text)];
  for (const kind of ["code", "link", "image"]) {
    const left = [...own[kind]];
    for (const item of english[kind]) {
      const at = left.indexOf(item);
      if (at < 0) out.push(`${kind} is missing or changed: ${item}`);
      else left.splice(at, 1);
    }
    // A name may be said twice where English says "it".
    for (const item of left) if (kind !== "code" || !english.code.includes(item)) out.push(`${kind} is not in the English text: ${item}`);
  }
  // Words no other language of the site has. Two of them outside code: a part was left in English.
  const left = new Set(own.plain.match(/\b(the|which|with|when|that|this|from|where|without|and|of)\b/g));
  if (left.size > 1) out.push(`has English left: ${[...left].join(", ")}`);
  if (own.strong !== english.strong) out.push(`has ${own.strong} **bold** parts instead of ${english.strong}`);
  if (own.em !== english.em) out.push(`has ${own.em} *emphasised* parts instead of ${english.em}`);
  if (/\*\*|`/.test(own.plain)) out.push("shows ** or ` as text: put a space around the bold part, or move the punctuation out of it");
  return out;
}
