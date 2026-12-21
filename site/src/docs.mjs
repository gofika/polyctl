// The documentation: README.md and docs/*.md of the repository as pages.
import { readFileSync } from "node:fs";
import { basename, dirname, join, normalize } from "node:path/posix";
import GithubSlugger from "github-slugger";
import MarkdownIt from "markdown-it";
import { esc, page, REPO } from "./html.mjs";

// File -> name in the menu. A file under docs/ that is not here is linked to on GitHub.
const PAGES = [
  ["Guide", [
    ["README.md", "Overview"],
    ["docs/commands.md", "Commands"],
    ["docs/accounts.md", "Accounts and profiles"],
    ["docs/configuration.md", "Configuration"],
    ["docs/interactive.md", "Terminals and scripts"],
    ["docs/instances.md", "Instance login"],
    ["docs/faq.md", "FAQ"],
  ]],
  ["Platforms", [
    ["docs/platforms/cf.md", "Cloudflare"],
    ["docs/platforms/aws.md", "AWS"],
    ["docs/platforms/gcp.md", "Google Cloud"],
    ["docs/platforms/aliyun.md", "Alibaba Cloud"],
    ["docs/platforms/namecom.md", "name.com"],
    ["docs/platforms/godaddy.md", "GoDaddy"],
    ["docs/platforms/spaceship.md", "Spaceship"],
  ]],
];

/** The pictures of the documentation, drawn at twice their size (pictures.mjs). */
export const IMAGES = "docs/images";

const addresses = new Map(PAGES.flatMap(([, files]) => files.map(([file]) => [file, file === "README.md" ? "/docs/" : `/${file.replace(/\.md$/, "")}/`])));

/** Where a link of a Markdown file leads on the site. */
function resolve(file, href) {
  if (/^[a-z]+:/i.test(href)) return href;
  const [target, anchor] = href.split("#");
  const path = target ? normalize(join(dirname(file), target)) : file;
  const hash = anchor ? `#${anchor}` : "";
  return addresses.has(path) ? addresses.get(path) + hash : `${REPO}/blob/main/${path}${hash}`;
}

/** The picture of a Markdown file: a file of docs/images/, which build.mjs publishes under /assets/docs/. */
function picture(root, file, src, alt, first) {
  const path = normalize(join(dirname(file), src));
  if (dirname(path) !== IMAGES || !path.endsWith(".png")) throw new Error(`${file}: ${src} is no picture of ${IMAGES}/`);
  const png = readFileSync(join(root, path)); // Its width and height are in the header.
  return `<img src="/assets/docs/${basename(path)}" alt="${esc(alt)}" width="${png.readUInt32BE(16) / 2}" height="${png.readUInt32BE(20) / 2}"${first ? "" : ' loading="lazy"'}>`;
}

/** Shell comments are set apart from the commands. */
function code(text, language) {
  if (!/^(sh|bash|powershell|yaml|cron)$/.test(language)) return esc(text);
  return text
    .split("\n")
    .map((line) => {
      const at = line.search(/(^|\s)#(\s|$)/);
      return at < 0 ? esc(line) : `${esc(line.slice(0, at))}<span class="comment">${esc(line.slice(at))}</span>`;
    })
    .join("\n");
}

function render(root, file) {
  const source = readFileSync(join(root, file), "utf8");
  const md = new MarkdownIt({ html: false });
  const slugger = new GithubSlugger();
  const tokens = md.parse(source, {});
  const headings = [];
  let title = "";
  let description = "";
  const plain = (inline) => inline.children.filter((c) => c.type === "text" || c.type === "code_inline").map((c) => c.content).join("");
  tokens.forEach((token, i) => {
    if (token.type === "heading_open") {
      const text = plain(tokens[i + 1]);
      const id = slugger.slug(text);
      token.attrSet("id", id);
      if (token.tag === "h1") title = text;
      else headings.push({ level: Number(token.tag[1]), id, text });
    }
    // The first paragraph; a claim of a few words above it says too little.
    if (token.type === "paragraph_open" && description.length < 50 && title) description = plain(tokens[i + 1]);
    // The Content-Security-Policy allows no style attribute: the alignment of a column is a class.
    const align = /^text-align:(\w+)$/.exec(token.attrGet("style") ?? "");
    if (align) token.attrs = [["class", align[1]]];
    for (const child of token.children ?? []) if (child.type === "link_open") child.attrSet("href", resolve(file, child.attrGet("href")));
  });
  // A flag or a name is not broken at its hyphens, unless it is as long as a line of a phone.
  md.renderer.rules.code_inline = (list, i) => `<code${/^\S{1,24}$/.test(list[i].content) ? ' class="whole"' : ""}>${esc(list[i].content)}</code>`;
  let pictures = 0;
  md.renderer.rules.image = (list, i) => picture(root, file, list[i].attrGet("src"), list[i].content, !pictures++);
  md.renderer.rules.fence = (list, i) => `<pre tabindex="0"><code>${code(list[i].content.replace(/\n$/, ""), list[i].info.trim())}</code></pre>\n`;
  // A corner without a heading is no heading.
  tokens.forEach((token, i) => {
    if (token.type === "th_open" && !tokens[i + 1].content) token.tag = tokens[i + 2].tag = "td";
  });
  md.renderer.rules.table_open = () => '<div class="scroll" tabindex="0" role="group" aria-label="Table"><table>\n';
  md.renderer.rules.table_close = () => "</table></div>\n";
  md.renderer.rules.heading_close = (list, i) => {
    const open = list[i - 2];
    return `${open.tag === "h1" ? "" : ` <a class="anchor" href="#${open.attrGet("id")}" aria-label="Link to this section">#</a>`}</${open.tag}>\n`;
  };
  // The menu lists the sections: the list of them at the top of a file is for reading it on GitHub.
  const all = md.renderer.render(tokens, md.options, {});
  const body = all.indexOf("<h2");
  const html = all.slice(0, body).replace(/<ul>\n(<li><a href="[^"#]*#[^"]+">.*<\/a><\/li>\n)+<\/ul>\n/, "") + all.slice(body);
  return { title, description, headings, html };
}

function menu(current, headings) {
  return PAGES.map(
    ([group, files]) => `<h2>${esc(group)}</h2>
<ul>
${files
  .map(([file, name]) => {
    const here = file === current;
    const sections = here ? headings.filter((h) => h.level === 2) : [];
    return `<li><a href="${addresses.get(file)}"${here ? ' aria-current="page"' : ""}>${esc(name)}</a>${sections.length ? `<ul>${sections.map((h) => `<li><a href="#${h.id}">${esc(h.text)}</a></li>`).join("")}</ul>` : ""}</li>`;
  })
  .join("\n")}
</ul>`,
  ).join("\n");
}

/** Address -> HTML of every page of the documentation. */
export function docs(root, t, all) {
  const out = new Map();
  for (const [, files] of PAGES)
    for (const [file, name] of files) {
      const { title, description, headings, html } = render(root, file);
      const short = description.length > 158 ? `${description.slice(0, 155).replace(/\s+\S*$/, "")}...` : description;
      const contents = menu(file, headings);
      out.set(
        addresses.get(file),
        page({
          texts: t,
          all,
          address: addresses.get(file),
          title: file === "README.md" ? "polyctl documentation" : `${name === title ? title : `${title} (${name})`.replace(/^(.+) \(\1\)$/, "$1")} - polyctl documentation`,
          description: short,
          className: "docs",
          section: "docs",
          body: `<div class="manual">
<details class="contents-small"><summary>Contents</summary><nav aria-label="Documentation">${contents}</nav></details>
<nav class="contents" aria-label="Documentation">${contents}</nav>
<main id="main" class="prose">
${html}
<p class="source"><a href="${REPO}/blob/main/${file}">This page on GitHub</a></p>
</main>
</div>`,
        }),
      );
    }
  return out;
}
