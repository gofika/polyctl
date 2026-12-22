# polyctl.top

The website of polyctl: a home page and the documentation of this repository, in 15 languages. Static files on Cloudflare Workers Static Assets; the Worker only sends the 404 page.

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
| `content/docs/<code>/<page>.json` | The translated texts of the documentation: the hash of an English text and its translation. |
| `src/docs.mjs` | The documentation pages, their menu, the search and the text it looks through (`assets/search-<code>.json`). The overview is the repository's `README.md` without what only GitHub needs; `TASKS` says where the rows of its table lead. |
| `src/manual.mjs` | Which files of the repository are pages (`PAGES`), and how they are taken apart into texts and put together with a translation. |
| `docs-texts.mjs` | Lists what a language lacks, writes it into files for translating, checks the translated files and keeps them. |
| `src/html.mjs` | The frame of every page. |
| `src/client/` | The scripts of the pages: `chosen.js` and `language.js` for the choice of the language, `copy.js` for the copy buttons, `home.js` for the examples, `docs.js` for the search and the menu. |
| `public/` | Files published as they are: stylesheet, fonts, icons, headers. |
| `build.mjs` | Writes `dist/`. Fails on a missing text, a link that leads nowhere, a missing file and a character the fonts do not have. |
| `pictures.mjs` | Draws `favicon.ico` and `apple-touch-icon.png` from the logo, the picture for shared links in each language (`share-<code>.png`) from the texts of the home page, and the pictures of the repository's `README.md` (`docs/images/`) from the examples (`npm run pictures`, needs `npx playwright install chromium --no-shell`). |
| `fonts.py` | Makes the fonts for the languages Atkinson Hyperlegible has no letters for, with only the characters the texts use, and writes `src/fonts.css` and `content/characters.json` (`uv run --script fonts.py`). Run it when a text gets a new character; `build.mjs` fails and says so when it is needed. |

## Languages

The site is in 15 languages. Each has its addresses, `/en/`, `/ja/`, `/zh-hant/` and so on, and the menu in the header lists them all. `/` and `/privacy/` are the English pages for everybody, with `/en/...` as their canonical address. Nobody is sent to another language because of the browser's language: a strip above the header offers it. Someone who chose a language gets it at `/` from then on; the choice is kept in the browser. The documentation works the same way: `/docs/` is English, `/ja/docs/` Japanese.

A new language needs `content/<code>.json` and the code in `LANGUAGES` of `src/html.mjs`, which is also the order of the menu. When Atkinson Hyperlegible does not have its letters, add a font to `SOURCES` in `fonts.py` and a `--sans` for the language in `public/assets/site.css`. Then run `fonts.py`.

## Translations of the documentation

`README.md` and `docs/*.md` are the only original. A translation has one entry for each paragraph, heading, item of a list, cell of a table and comment in an example; the commands, their outputs and the pictures come from the original. When an English text changes, its translations no longer apply: the pages show that text in English until it is translated again, and `build.mjs` prints how many there are. A change of the documentation can therefore be published at once and translated later:

```sh
node docs-texts.mjs                 # how many texts each language lacks
node docs-texts.mjs todo /tmp/texts # writes them to /tmp/texts/<code>/*.txt
# save the translation of each file beside it as <name>.done.txt
node docs-texts.mjs take /tmp/texts/*
node docs-texts.mjs prune           # drops the translations of texts that are gone
uv run --script fonts.py            # when there are new characters
```

[content/docs/TRANSLATING.md](content/docs/TRANSLATING.md) has the rules and the words for each language. `take` refuses a translation that lost or changed a command, a link or a bold part, or has English left in it.

## Fonts

[Atkinson Hyperlegible Next and Mono](https://www.brailleinstitute.org/freefont/) and [Noto Sans](https://fonts.google.com/noto) for Chinese, Japanese, Korean, Russian and Vietnamese, all under the SIL Open Font License; the licence files are beside the fonts.
