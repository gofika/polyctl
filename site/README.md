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
| `content/<code>.json` | The texts of the home page and the privacy page, one file per language. English is the original; all files have the same keys in the same order. `\|` in a heading marks where a line may break. |
| `src/home.mjs` | The home page, the privacy page and the 404 page. |
| `src/demos.mjs` | The example accounts and the example commands with their output. |
| `src/docs.mjs` | The documentation pages, from `README.md` and `docs/*.md`, and their menu (`PAGES`). |
| `src/html.mjs` | The frame of every page. |
| `src/client/` | The scripts of the pages. |
| `public/` | Files published as they are: stylesheet, fonts, icons, headers. |
| `build.mjs` | Writes `dist/`. Fails on a missing text, a link that leads nowhere, a missing file and a character the fonts do not have. |
| `pictures.mjs` | Draws `favicon.ico`, `apple-touch-icon.png` and `share.png` from the logo, and the pictures of the repository's `README.md` (`docs/images/`) from the examples (`npm run pictures`, needs `npx playwright install chromium --no-shell`). |
| `fonts.py` | Makes the fonts for the languages Atkinson Hyperlegible has no letters for, with only the characters the texts use, and writes `src/fonts.css` and `content/characters.json` (`uv run --script fonts.py`). Run it when a text gets a new character; `build.mjs` fails and says so when it is needed. |

## Languages

The site is in 15 languages. Each has its addresses, `/en/`, `/ja/`, `/zh-hant/` and so on, and the menu in the header lists them all. `/` and `/privacy/` are the English pages for everybody, with `/en/...` as their canonical address. Nobody is sent to another language because of the browser's language: a strip above the header offers it. Someone who chose a language gets it at `/` from then on; the choice is kept in the browser. The documentation is English only.

A new language needs `content/<code>.json` and the code in `LANGUAGES` of `src/html.mjs`, which is also the order of the menu. When Atkinson Hyperlegible does not have its letters, add a font to `SOURCES` in `fonts.py` and a `--sans` for the language in `public/assets/site.css`. Then run `fonts.py`.

## Fonts

[Atkinson Hyperlegible Next and Mono](https://www.brailleinstitute.org/freefont/) and [Noto Sans](https://fonts.google.com/noto) for Chinese, Japanese, Korean, Russian and Vietnamese, all under the SIL Open Font License; the licence files are beside the fonts.
