// The documentation: README.md and docs/*.md of the repository as pages, in every
// language. What a translation lacks is shown in English.
import { readFileSync } from "node:fs";
import { basename, dirname, join, normalize } from "node:path/posix";
import GithubSlugger from "github-slugger";
import { esc, page, REPO } from "./html.mjs";
import { FILES, lines, markdown, PAGES, parse, translate, translations } from "./manual.mjs";

// Where the overview sends someone for each task of its table, by the command of the row.
const TASKS = [
  ["polyctl domain which", "docs/commands.md#routing-rules"],
  ["polyctl domain", "docs/commands.md#domains"],
  ["polyctl find", "docs/commands.md#finding-resources-by-ip-dns-name-or-resource-name"],
  ["polyctl dns ensure", "docs/commands.md#dns-ensure"],
  ["polyctl cert ensure", "docs/commands.md#cert-ensure"],
  ["polyctl cert deploy", "docs/commands.md#deploying-certificates"],
  ["polyctl aws ec2 instance create", "docs/platforms/aws.md#ec2-instances"],
];

/** Makes the first cell of each row of the first table a link to where its command is explained. */
function linkTasks(tokens) {
  const end = tokens.findIndex((token) => token.type === "tbody_close");
  for (let i = tokens.findIndex((token) => token.type === "tbody_open"); i < end; i++) {
    if (tokens[i].type !== "tr_open") continue;
    const [task, how] = tokens.slice(i, end).filter((token) => token.type === "inline");
    const command = how.children.find((c) => c.type === "code_inline").content;
    const to = TASKS.find(([start]) => command.startsWith(start));
    if (!to) throw new Error(`README.md: no page for the task of ${command}`);
    const [open, close] = markdown.parseInline(`[.](${to[1]})`, {})[0].children.filter((c) => c.type.startsWith("link_"));
    task.children = [open, ...task.children, close];
  }
}

/** The words of an inline text, as someone reads them. */
const words = (inline) => inline.children.map((c) => (c.type === "text" || c.type === "code_inline" ? c.content : /break$/.test(c.type) ? " " : "")).join("");

/** What the search looks through: one entry for each section, [anchor, heading, headings above it, text]. */
function sections(tokens) {
  const out = [];
  const above = [];
  tokens.forEach((token, i) => {
    if (token.type === "heading_open") {
      const level = Number(token.tag[1]);
      const text = words(tokens[i + 1]);
      above.length = Math.max(0, level - 2);
      out.push([level === 1 ? "" : token.attrGet("id"), text, above.filter(Boolean).join(" / "), []]);
      if (level > 1) above[level - 2] = text;
    } else if (token.type === "inline" && tokens[i - 1].type !== "heading_open") out.at(-1)[3].push(words(token));
    else if (token.type === "fence") out.at(-1)[3].push((token.lines ?? lines(token)).map((line) => line.join("").trim()).join(" "));
  });
  return out.map(([id, heading, path, text]) => [id, heading, path, text.join(" ").replace(/\s+/g, " ").trim()]);
}

/** The pictures of the documentation, drawn at twice their size (pictures.mjs). */
export const IMAGES = "docs/images";

/** File -> address below the language. */
const paths = new Map(FILES.map(({ file }) => [file, file === "README.md" ? "docs/" : `${file.replace(/\.md$/, "")}/`]));

/** Where a link of a Markdown file leads on the site; base is "/" or "/<code>/". */
function resolve(base, file, href) {
  if (/^[a-z]+:/i.test(href)) return href;
  const [target, anchor] = href.split("#");
  const path = target ? normalize(join(dirname(file), target)) : file;
  const hash = anchor ? `#${anchor}` : "";
  return paths.has(path) ? base + paths.get(path) + hash : `${REPO}/blob/main/${path}${hash}`;
}

/** The picture of a Markdown file: a file of docs/images/, which build.mjs publishes under /assets/docs/. */
function picture(root, file, src, alt, first) {
  const path = normalize(join(dirname(file), src));
  if (dirname(path) !== IMAGES || !path.endsWith(".png")) throw new Error(`${file}: ${src} is no picture of ${IMAGES}/`);
  const png = readFileSync(join(root, path)); // Its width and height are in the header.
  return `<img src="/assets/docs/${basename(path)}" alt="${esc(alt)}" width="${png.readUInt32BE(16) / 2}" height="${png.readUInt32BE(20) / 2}"${first ? "" : ' loading="lazy"'}>`;
}

/** One file as HTML. texts: the translations of its language, null for English. */
function render(root, file, base, t, texts) {
  const md = markdown;
  const slugger = new GithubSlugger();
  const tokens = parse(root, file);
  const headings = [];
  const plain = (inline) => inline.children.filter((c) => c.type === "text" || c.type === "code_inline").map((c) => c.content).join("");
  // Sections have the same address in every language: the one of their English heading.
  // The description is the first paragraph; a claim of a few words above it says too little.
  let first = "";
  let described = -1;
  tokens.forEach((token, i) => {
    if (token.type === "heading_open") token.attrSet("id", slugger.slug(plain(tokens[i + 1])));
    if (token.type === "paragraph_open" && first.length < 50 && i > 2) first = plain(tokens[(described = i + 1)]);
  });
  const missing = texts ? translate(tokens, texts) : 0;
  const index = sections(tokens);
  if (file === "README.md") {
    linkTasks(tokens);
    // Its title says what the page is; the section of the pages would have the same one.
    const rename = (at, content) => Object.assign(tokens[at], markdown.parseInline(content, {})[0]);
    rename(1, t.docs_title);
    rename(tokens.findIndex((token) => token.type === "heading_open" && token.attrGet("id") === "documentation") + 1, t.docs_contents);
    index[0][1] = t.docs_title;
  }
  const title = plain(tokens[1]);
  tokens.forEach((token, i) => {
    if (token.type === "heading_open" && token.tag !== "h1") headings.push({ level: Number(token.tag[1]), id: token.attrGet("id"), text: plain(tokens[i + 1]) });
    // The Content-Security-Policy allows no style attribute: the alignment of a column is a class.
    const align = /^text-align:(\w+)$/.exec(token.attrGet("style") ?? "");
    if (align) token.attrs = [["class", align[1]]];
    for (const child of token.children ?? []) if (child.type === "link_open") child.attrSet("href", resolve(base, file, child.attrGet("href")));
  });
  // A flag or a name is not broken at its hyphens, unless it is as long as a line of a phone.
  md.renderer.rules.code_inline = (list, i) => `<code${/^\S{1,24}$/.test(list[i].content) ? ' class="whole"' : ""}>${esc(list[i].content)}</code>`;
  let pictures = 0;
  md.renderer.rules.image = (list, i) => picture(root, file, list[i].attrGet("src"), list[i].content, !pictures++);
  // Comments are set apart from the commands.
  const line = ([code, comment]) => esc(code) + (comment && `<span class="comment">${esc(comment)}</span>`);
  md.renderer.rules.fence = (list, i) => `<div class="example"><pre tabindex="0"><code>${(list[i].lines ?? lines(list[i])).map(line).join("\n")}</code></pre><button type="button" class="copy-icon" data-copy data-done="${esc(t.copied)}" aria-label="${esc(t.copy)}" title="${esc(t.copy)}"></button></div>\n`;
  // A corner without a heading is no heading.
  tokens.forEach((token, i) => {
    if (token.type === "th_open" && !tokens[i + 1].content) token.tag = tokens[i + 2].tag = "td";
  });
  md.renderer.rules.table_open = () => `<div class="scroll" tabindex="0" role="group" aria-label="${esc(t.docs_table)}"><table>\n`;
  md.renderer.rules.table_close = () => "</table></div>\n";
  md.renderer.rules.heading_close = (list, i) => {
    const open = list[i - 2];
    return `${open.tag === "h1" ? "" : ` <a class="anchor" href="#${open.attrGet("id")}" aria-label="${esc(t.docs_section)}">#</a>`}</${open.tag}>\n`;
  };
  // The menu lists the sections: the list of them at the top of a file is for reading it on GitHub.
  const all = md.renderer.render(tokens, md.options, {});
  const body = all.indexOf("<h2");
  const html = all.slice(0, body).replace(/<ul>\n(<li><a href="[^"#]*#[^"]+">.*<\/a><\/li>\n)+<\/ul>\n/, "") + all.slice(body);
  return { title, description: plain(tokens[described]), headings, html, missing, index };
}

/** The name of a page in the menu. */
const named = (t, { page: name, platform }) => platform ?? t[name === "aliyun" ? name : `docs_${name}`];

/** The sections of a page, and the sections in each. */
function outline(headings) {
  const list = (level, all) => {
    const starts = all.flatMap((h, i) => (h.level === level ? [i] : []));
    if (level > 3 || !starts.length) return "";
    return `<ul>${starts.map((at, i) => `<li><a href="#${all[at].id}">${esc(all[at].text)}</a>${list(level + 1, all.slice(at + 1, starts[i + 1]))}</li>`).join("")}</ul>`;
  };
  return list(2, headings);
}

function menu(t, base, current, headings) {
  return PAGES.map(
    ([group, files]) => `<h2>${esc(t[group])}</h2>
<ul>
${files
  .map((entry) => {
    const here = entry.file === current;
    return `<li><a href="${base}${paths.get(entry.file)}"${here ? ' aria-current="page"' : ""}>${esc(named(t, entry))}</a>${here ? outline(headings) : ""}</li>`;
  })
  .join("\n")}
</ul>`,
  ).join("\n");
}

const lens = `<svg class="lens" viewBox="0 0 20 20" aria-hidden="true"><g fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="8.500" cy="8.500" r="5.500"/><path d="m13 13 4.500 4.500"/></g></svg>`;

/** The search, which client/docs.js opens and fills. */
const search = (t, base) => `<dialog class="search" aria-label="${esc(t.docs_search)}" closedby="any" data-index="/assets/search-${t.code}.json" data-base="${base}" data-found="${esc(t.docs_search_found)}" data-none="${esc(t.docs_search_none)}" data-failed="${esc(t.docs_search_failed)}" data-same="${esc(t.docs_search_same)}">
<div class="field">${lens}<input type="search" aria-label="${esc(t.docs_search)}" placeholder="${esc(t.docs_search)}" autocomplete="off" autocapitalize="off" spellcheck="false" enterkeyhint="go" autofocus><button type="button" class="close" aria-label="${esc(t.docs_search_close)}">×</button></div>
<p class="state" role="status"></p>
<ul></ul>
</dialog>`;

/** A description of at most 158 columns; a Chinese, Japanese or Korean character takes two. */
function shorten(text) {
  const wide = (c) => (/[\u1100-\u11ff\u2e80-\ua4cf\uac00-\ud7a3\uf900-\ufaff\uff00-\uff60]/.test(c) ? 2 : 1);
  let columns = 0;
  const end = [...text].findIndex((c) => (columns += wide(c)) > 158);
  if (end < 0) return text;
  const cut = [...text].slice(0, end - 3).join("");
  return `${/\s\S{0,25}$/.test(cut) ? cut.replace(/\s+\S*$/, "") : cut}...`;
}

/**
 * Address -> HTML of every page of the documentation in the language of `t`.
 * bare: the copy on the addresses without a language. The second value is the
 * number of texts that are in English for want of a translation, the third what
 * the search of the language reads.
 */
export function docs(root, site, t, all, bare) {
  const out = new Map();
  const base = bare ? "/" : `/${t.code}/`;
  const texts = t.code === "en" ? null : translations(site, t.code);
  let missing = 0;
  const index = [];
  for (const entry of FILES) {
    const { file } = entry;
    const made = render(root, file, base, t, texts);
    missing += made.missing;
    const name = named(t, entry);
    index.push({ address: paths.get(file), name, sections: made.index });
    const contents = menu(t, base, file, made.headings);
    out.set(
      base + paths.get(file),
      page({
        texts: t,
        all,
        path: paths.get(file),
        bare,
        title: file === "README.md" ? t.docs_title : `${name === made.title ? name : `${made.title} (${name})`.replace(/^(.+) \(\1\)$/, "$1")} - ${t.docs_title}`,
        description: shorten(made.description),
        className: "docs",
        section: "docs",
        scripts: ["copy.js", "docs.js"],
        body: `<div class="manual">
<div class="side">
<button type="button" class="find">${lens}<span>${esc(t.docs_search)}</span><kbd aria-hidden="true">/</kbd></button>
<details class="contents-small"><summary>${esc(t.docs_contents)}</summary><nav aria-label="${esc(t.foot_docs)}">${contents}</nav></details>
<nav class="contents" aria-label="${esc(t.foot_docs)}">${contents}</nav>
</div>
<main id="main" class="prose">
${made.html}
<p class="source">${texts ? `${esc(t.docs_translated)} <a href="/en/${paths.get(file)}" hreflang="en" lang="en">English</a><br>` : ""}<a href="${REPO}/blob/main/${file}">${esc(t.docs_source)}</a></p>
</main>
</div>
${search(t, base)}`,
      }),
    );
  }
  return [out, missing, index];
}
