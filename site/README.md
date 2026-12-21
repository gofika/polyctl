# polyctl.top

The website of polyctl: a home page in English and Simplified Chinese, and the documentation of this repository as pages. Static files on Cloudflare Workers Static Assets; the Worker only sends the 404 page.

```sh
npm ci
npm run dev       # build and serve on this computer
npm run build     # build what a deploy uploads, into dist/ and .cloudflare/
npm run deploy    # build and put it on https://polyctl.top
```

`npm run deploy` needs a login of `cf` or `CLOUDFLARE_API_TOKEN`.

| Path | Holds |
| --- | --- |
| `content/en.json`, `content/zh.json` | The texts of the home page and the privacy page. English is the original; both files have the same keys. |
| `src/home.mjs` | The home page, the privacy page and the 404 page. |
| `src/demos.mjs` | The example accounts and the example commands with their output. |
| `src/docs.mjs` | The documentation pages, from `README.md` and `docs/*.md`, and their menu (`PAGES`). |
| `src/html.mjs` | The frame of every page. |
| `src/client/` | The scripts of the pages. |
| `public/` | Files published as they are: stylesheet, fonts, icons, headers. |
| `build.mjs` | Writes `dist/`. Fails on a missing text, a link that leads nowhere, a missing file and a character the Chinese font does not have. |
| `pictures.mjs` | Draws `favicon.ico`, `apple-touch-icon.png` and `share.png` from the logo, and the pictures of the repository's `README.md` (`docs/images/`) from the examples (`npm run pictures`, needs `npx playwright install chromium --no-shell`). |
| `fonts.py` | Makes the Chinese fonts with the characters `content/zh.json` uses (`uv run --script fonts.py`). |

## Languages

Each language has its addresses, `/en/` and `/zh/`. `/` and `/privacy/` are the English pages for everybody, with `/en/...` as their canonical address. Nobody is sent to another language because of the browser's language: a bar at the bottom of the window offers it. Someone who chose a language gets it at `/` from then on; the choice is kept in the browser. The documentation is English only.

A new language needs `content/<code>.json`, the code in `LANGUAGES` of `src/html.mjs`, and a font when Atkinson Hyperlegible does not have its letters.

## Fonts

[Atkinson Hyperlegible Next and Mono](https://www.brailleinstitute.org/freefont/) and [Noto Sans SC](https://fonts.google.com/noto/specimen/Noto+Sans+SC), all under the SIL Open Font License; the licence files are beside the fonts.
