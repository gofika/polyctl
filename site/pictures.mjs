// Draws the pictures made from the logo: public/favicon.ico (16, 32 and 48
// pixels), public/apple-touch-icon.png and public/assets/share-<code>.png, the
// picture of a shared link in each language; and the pictures of README.md,
// docs/images/*.png, from the examples of the home page (src/demos.mjs). Run it
// after a change of the logo, of the claim, of an example or of the stylesheet:
//
//     npm run pictures
//
// Needs the full Chromium of Playwright: npx playwright install chromium --no-shell
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, extname, join } from "node:path";
import { chromium } from "playwright";
import { answer, board, DEMOS } from "./src/demos.mjs";
import { esc, heading, LANGUAGES, ORIGIN } from "./src/html.mjs";

const PUBLIC = join(import.meta.dirname, "public");
const IMAGES = join(dirname(import.meta.dirname), "docs/images");
const texts = (code) => JSON.parse(readFileSync(join(import.meta.dirname, `content/${code}.json`), "utf8"));
const english = texts("en");

// Tab size: the same picture, larger in its square and with thicker lines.
const small = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#0e264a"/><path d="M16 3.200 27.100 9.600v12.800L16 28.800 4.900 22.400V9.600z" fill="none" stroke="#17cbf4" stroke-width="2.800" stroke-linejoin="round"/><path d="m10.700 11.700 4.300 4.300-4.300 4.300" fill="none" stroke="#fff" stroke-width="2.900" stroke-linejoin="round" stroke-linecap="round"/><path d="M16.900 20.600h4.600" stroke="#17cbf4" stroke-width="2.800" stroke-linecap="round"/></svg>`;
// 16 pixels: drawn pixel by pixel, because lines between two pixels are blurred.
const grid = `
.nnnnnnccnnnnnn.
nnnnnccccccnnnnn
nnnccccnnccccnnn
nccccnnnnnnccccn
nccnnnnnnnnnnccn
nccnwwnnnnnnnccn
nccnnwwnnnnnnccn
nccnnnwwnnnnnccn
nccnnwwnnnnnnccn
nccnwwnnnnnnnccn
nccnnnnnccccnccn
nccnnnnnnnnnnccn
nccccnnnnnnccccn
nnnccccnnccccnnn
nnnnnccccccnnnnn
.nnnnnnccnnnnnn.`.trim().split("\n");
const ink = { n: "#0e264a", c: "#17cbf4", w: "#fff" };
const tiny = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" shape-rendering="crispEdges">${grid.flatMap((line, y) => [...line].map((k, x) => (ink[k] ? `<rect x="${x}" y="${y}" width="1" height="1" fill="${ink[k]}"/>` : ""))).join("")}</svg>`;
const logo = readFileSync(join(PUBLIC, "assets/logo.svg"), "utf8");
const bare = logo.replace(/<rect width="512"[^>]*\/>/, "").replace('viewBox="0 0 512 512"', 'viewBox="100 80 312 352"');

const browser = await chromium.launch({ channel: "chromium" });
async function draw(html, width, height, transparent = false) {
  const page = await browser.newPage({ viewport: { width, height } });
  await page.setContent(`<style>*{margin:0;box-sizing:border-box}svg{display:block}</style>${html}`);
  await page.evaluate(() => document.fonts.ready);
  const png = await page.screenshot({ omitBackground: transparent });
  await page.close();
  return png;
}

const sizes = [16, 32, 48];
const icons = [];
for (const n of sizes) icons.push(await draw((n === 16 ? tiny : small).replace("<svg ", `<svg width="${n}" height="${n}" `), n, n, true));
// An .ico file: a header, one 16-byte entry per picture, then the PNG files.
const head = Buffer.alloc(6 + 16 * sizes.length);
head.writeUInt16LE(1, 2);
head.writeUInt16LE(sizes.length, 4);
let offset = head.length;
sizes.forEach((n, i) => {
  const at = 6 + 16 * i;
  head.writeUInt8(n, at);
  head.writeUInt8(n, at + 1);
  head.writeUInt16LE(1, at + 4);
  head.writeUInt16LE(32, at + 6);
  head.writeUInt32LE(icons[i].length, at + 8);
  head.writeUInt32LE(offset, at + 12);
  offset += icons[i].length;
});
writeFileSync(join(PUBLIC, "favicon.ico"), Buffer.concat([head, ...icons]));
writeFileSync(join(PUBLIC, "apple-touch-icon.png"), await draw(logo.replace("<svg ", '<svg width="180" height="180" '), 180, 180));

// Pages with the stylesheet and the fonts of the site.
const types = { ".css": "text/css", ".woff2": "font/woff2" };
async function styled(options) {
  const page = await browser.newPage({ colorScheme: "dark", reducedMotion: "reduce", ...options });
  await page.route("**/*", (route) => {
    const { pathname } = new URL(route.request().url());
    if (pathname === "/") return route.fulfill({ contentType: "text/html", body: "<!DOCTYPE html><title>pictures</title>" });
    const body = readFileSync(join(PUBLIC, pathname));
    const more = pathname.endsWith("/site.css") ? readFileSync(join(import.meta.dirname, "src/fonts.css")) : "";
    return route.fulfill({ contentType: types[extname(pathname)], body: more ? Buffer.concat([more, body]) : body });
  });
  const show = async (lang, css, html) => {
    await page.goto(`${ORIGIN}/`);
    await page.setContent(`<!DOCTYPE html><html lang="${lang}"><link rel="stylesheet" href="${ORIGIN}/assets/site.css"><style>${css}</style><body>${html}`);
    await page.evaluate(() => document.fonts.ready);
  };
  return { page, show };
}

const shared = await styled({ viewport: { width: 1200, height: 630 } });
for (const code of LANGUAGES) {
  const t = texts(code);
  await shared.show(
    t.lang,
    `body{width:1200px;height:630px;background:#0e264a;color:#fff;padding:72px 80px;display:flex;flex-direction:column;justify-content:space-between}
.brand{gap:22px;font-size:46px;margin:0}.brand svg{height:76px;width:auto}
h1{font-size:84px;line-height:1.08;letter-spacing:-.022em}:lang(zh) h1,:lang(ja) h1,:lang(ko) h1{font-size:96px;letter-spacing:0}h1.long{font-size:72px}p{font-size:31px;color:#b4c9dd;text-wrap:balance}`,
    `<div class="brand">${bare}polyctl</div><h1>${heading(t.h1)}</h1><p>AWS, Google Cloud, ${esc(t.aliyun)}, Cloudflare, name.com, GoDaddy, Spaceship</p>`,
  );
  await shared.page.evaluate(() => {
    const h1 = document.querySelector("h1");
    if (h1.offsetHeight > 2.5 * parseFloat(getComputedStyle(h1).lineHeight)) h1.className = "long"; // Three lines
  });
  if (await shared.page.evaluate(() => document.documentElement.scrollHeight > innerHeight || document.documentElement.scrollWidth > innerWidth)) throw new Error(`share-${code}: the text is larger than the picture`);
  writeFileSync(join(PUBLIC, `assets/share-${code}.png`), await shared.page.screenshot());
}

// The pictures of README.md: a terminal of the home page, twice as fine as it is
// wide on GitHub.
const demo = (key) => DEMOS.find((d) => d.key === key);
/** A question of polyctl on a terminal; the first option is under the cursor. */
const question = ({ command, title, options }) => `<p class="line"><span class="prompt">$</span> <code>${esc(command)}</code></p>
<pre class="ask"><b>${esc(title)}</b>
${options.map((o, i) => (i ? `  ${esc(o)}` : `<i>&gt;</i> <em>${esc(o)}</em>`)).join("\n")}</pre>
<pre class="keys">enter confirm • esc cancel • ↑/↓ move • / filter</pre>`;
const pictures = {
  overview: `<div class="switchboard">${board(english, demo("list"))}<div class="terminal"><div class="answer">${answer(demo("list"))}</div></div></div>`,
  find: answer(demo("find")),
  "dns-ensure":
    answer({ command: `${demo("ensure").command} --dry-run`, output: demo("ensure").output.replace("ACTION ", "ACTION      ").replace("updated ", "would update ") }) + answer(demo("ensure")),
  "choose-account": question({
    command: "polyctl dns list example.net",
    title: 'Ambiguous owner of zone "example.net"; use which one?',
    options: ["aws/default  account 123456789012  zone  example.net  id Z08412763KX5T2QWJ9NB", "aws/acme     account 210987654321  zone  example.net  id Z01957382MB6R4YHD1PC"],
  }),
  access: answer(demo("access")),
  cert: answer(demo("cert")),
  login: question({
    command: "polyctl auth login aws",
    title: "How do you want to log in?",
    options: [
      "Sign in to the AWS console, then create an access key  one account, no expiry",
      "Sign in to the AWS console in the browser              one account, ends with the sign-in session",
      "Enter an access key                                    one account",
      "Use a profile of ~/.aws/config                         every account the ~/.aws profiles reach",
    ],
  }),
};
const { page: terminal, show } = await styled({ viewport: { width: 940, height: 900 }, deviceScaleFactor: 2 });
mkdirSync(IMAGES, { recursive: true });
for (const [name, html] of Object.entries(pictures)) {
  await show("en", `body{background:none;color-scheme:dark}
.picture{border:1px solid #24395a;border-radius:8px;overflow:hidden;color:#fff}
.picture.board-on-top{background:var(--navy);padding:1.5rem 1.5rem 1.6rem}
.switchboard{margin:0}.board{--label:7rem}.switchboard .terminal{grid-column:1/-1}
.picture>.terminal{border-radius:0}
.answer{padding-block:1.25rem 1.4rem;overflow:hidden}.answer pre+.line{margin-top:1.5rem}
.ask{border-left:3px solid #3b5c86;padding-left:.8rem}.ask b{color:#fff}.ask i{font-style:normal;color:#f780e2}.ask em{font-style:normal;color:#2fd6a3}
.keys{margin-top:1rem;color:#9cb7d1!important}`,
    `<div class="picture${name === "overview" ? " board-on-top" : ""}">${name === "overview" ? html : `<div class="terminal"><div class="answer">${html}</div></div>`}</div>`);
  const cut = await terminal.evaluate(() => [...document.querySelectorAll(".answer")].some((a) => a.scrollWidth > a.clientWidth));
  if (cut) throw new Error(`${name}: a line is wider than the picture`);
  await terminal.locator(".picture").screenshot({ path: join(IMAGES, `${name}.png`), omitBackground: true });
}
await browser.close();
