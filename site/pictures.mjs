// Draws the pictures made from the logo: public/favicon.ico (16, 32 and 48
// pixels), public/apple-touch-icon.png and public/assets/share.png, the picture
// of a shared link. Run it after a change of the logo or of the claim:
//
//     npm run pictures
//
// Needs the full Chromium of Playwright: npx playwright install chromium --no-shell
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromium } from "playwright";

const PUBLIC = join(import.meta.dirname, "public");
const font = readFileSync(join(PUBLIC, "assets/fonts/atkinson-hyperlegible-next-latin-wght-normal.woff2")).toString("base64");
const claim = JSON.parse(readFileSync(join(import.meta.dirname, "content/en.json"), "utf8")).h1.replace(". ", ".<br>");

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

writeFileSync(
  join(PUBLIC, "assets/share.png"),
  await draw(
    `<style>@font-face{font-family:A;src:url(data:font/woff2;base64,${font}) format("woff2");font-weight:200 800}
body{width:1200px;height:630px;background:#0e264a;color:#fff;font-family:A;padding:72px 80px;display:flex;flex-direction:column;justify-content:space-between}
.brand{display:flex;align-items:center;gap:22px;font-size:46px;font-weight:640}.brand svg{height:76px;width:auto}
h1{font-size:84px;line-height:1.04;font-weight:640;letter-spacing:-.022em}p{font-size:31px;color:#b4c9dd;text-wrap:balance}</style>
<div class="brand">${bare}polyctl</div><h1>${claim}</h1><p>AWS, Google Cloud, Alibaba Cloud, Cloudflare, name.com, GoDaddy, Spaceship</p>`,
    1200,
    630,
  ),
);
await browser.close();
