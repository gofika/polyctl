# /// script
# requires-python = ">=3.13"
# dependencies = ["fonttools[woff]==4.69.1"]
# ///
"""Make the Noto Sans fonts of the site, each with only the characters its language uses.

    uv run --script fonts.py

Atkinson Hyperlegible has the letters of most languages of the site. Noto Sans
has the others: Chinese, Japanese, Korean, Russian and Vietnamese. Run this
when a text of content/ got a character the fonts do not have; build.mjs says
so. It writes

    public/assets/fonts/noto-sans-<code>.woff2         the characters of the texts
    public/assets/fonts/noto-sans-<code>-docs.woff2    what the documentation needs besides
    public/assets/fonts/noto-sans-<code>-offer.woff2   the name of the language and the
                                                       texts of the strip that offers it:
                                                       pages in other languages show these
    src/fonts.css                                      the @font-face rules
    content/characters.json                            what each font has, for build.mjs
"""

import io
import json
import string
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

SITE = Path(__file__).parent
FONTS = SITE / "public" / "assets" / "fonts"
SOURCE = "https://github.com/google/fonts/raw/a85815a42757630ce188fdad368c2dfc444d4773/ofl/"
SOURCES = {
    "zh": "notosanssc/NotoSansSC%5Bwght%5D.ttf",
    "zh-hant": "notosanstc/NotoSansTC%5Bwght%5D.ttf",
    "ja": "notosansjp/NotoSansJP%5Bwght%5D.ttf",
    "ko": "notosanskr/NotoSansKR%5Bwght%5D.ttf",
    "ru": "notosans/NotoSans%5Bwdth%2Cwght%5D.ttf",
    "vi": "notosans/NotoSans%5Bwdth%2Cwght%5D.ttf",
}
# Atkinson has some letters of Vietnamese but not all: a word would be in two fonts. Noto has them all.
WHOLE = {"vi"}
# What the stylesheet and the scripts write themselves: an empty cell of the table, the button that closes the strip.
SIGNS = "–×"
# Quotation marks, dashes and dots have one code for Latin and for these, but another shape and width.
MARKS = "—…‘’“”"
OWN_MARKS = {"zh", "zh-hant", "ja"}
# Punctuation a small change of a text is likely to need.
PUNCTUATION = {"zh": "，。、；：？！（）《》", "zh-hant": "，。、；：？！（）「」『』《》", "ja": "、。！？（）「」『』・ー", "ko": "·"}


def download(name: str) -> bytes:
    with urllib.request.urlopen(SOURCE + name, timeout=120) as answer:
        return answer.read()


def atkinson() -> set[str]:
    """What the two files of Atkinson Hyperlegible Next have, as site.css divides them."""
    latin, extended = (set(TTFont(FONTS / f"atkinson-hyperlegible-next-{part}-wght-normal.woff2").getBestCmap()) for part in ("latin", "latin-ext"))
    return {chr(c) for c in latin | {c for c in extended if 0x100 <= c <= 0x2BA or 0x1E00 <= c <= 0x1E9F or 0x20A0 <= c <= 0x20AB}}


def write(source: Path, characters: set[str], name: str) -> None:
    font = TTFont(source, recalcTimestamp=False)  # The same characters give the same file.
    if "wdth" in {axis.axisTag for axis in font["fvar"].axes}:
        normal = io.BytesIO()
        instancer.instantiateVariableFont(font, {"wdth": 100}).save(normal)
        font = TTFont(normal, recalcTimestamp=False)  # The subsetter does not take the tables as the instancer leaves them.
    subsetter = subset.Subsetter(subset.Options(flavor="woff2", layout_features=["kern", "palt", "locl", "ccmp", "mark", "mkmk"], hinting=False))
    subsetter.populate(text="".join(sorted(characters)))
    subsetter.subset(font)
    lacking = characters - {chr(c) for c in font.getBestCmap()}
    if lacking:
        raise SystemExit(f"{name}: Noto Sans has no {' '.join(f'{c} U+{ord(c):04X}' for c in sorted(lacking))}")
    # The weights of the stylesheet: 400 for text, 640 for headings.
    font = instancer.instantiateVariableFont(font, {"wght": (400, 640)})
    font.flavor = "woff2"
    font.save(FONTS / name)
    print(f"{name}: {len(characters)} characters, {(FONTS / name).stat().st_size / 1024:.0f} KB")


def ranges(characters: set[str]) -> str:
    return ", ".join(f"U+{ord(c):04X}" for c in sorted(characters))


def face(family: str, name: str, characters: set[str] | None = None) -> str:
    only = f" unicode-range: {ranges(characters)};" if characters else ""
    return f'@font-face {{ font-family: "{family}"; src: url("/assets/fonts/{name}") format("woff2"); font-weight: 400 640; font-display: swap;{only} }}\n'


def documentation(code: str) -> set[str]:
    """The characters of the translated documentation. A line break in a comment is none."""
    pages = (SITE / "content" / "docs" / code).glob("*.json")
    return {c for path in pages for text in json.loads(path.read_text("utf-8")).values() for c in text} - {"\n"}


def main() -> None:
    texts = {path.stem: json.loads(path.read_text("utf-8")) for path in sorted((SITE / "content").glob("*.json")) if path.stem != "characters"}
    latin = atkinson()
    has = {"atkinson": latin}
    css = "/* Made by fonts.py: change it there. */\n"
    with tempfile.TemporaryDirectory() as directory:
        files = {name: Path(directory) / f"{i}.ttf" for i, name in enumerate(sorted(set(SOURCES.values())))}
        with ThreadPoolExecutor() as pool:
            for path, data in zip(files.values(), pool.map(download, files)):
                path.write_bytes(data)
        for old in FONTS.glob("noto-sans-*.woff2"):
            old.unlink()
        for code, text in texts.items():
            used, manual = set("".join(text.values())), documentation(code)
            if code not in SOURCES:
                if lacking := (used | manual) - latin:
                    raise SystemExit(f"the texts of {code}: Atkinson has no {' '.join(f'{c} U+{ord(c):04X}' for c in sorted(lacking))}")
                continue
            source = files[SOURCES[code]]
            wanted = used | set(string.printable.strip() + SIGNS) if code in WHOLE else used - latin
            wanted |= set(PUNCTUATION.get(code, "")) | (set(MARKS) if code in OWN_MARKS else set())
            offered = set(text["name"] + text["hint_text"] + text["hint_go"] + "×") & wanted
            write(source, wanted, f"noto-sans-{code}.woff2")
            write(source, offered, f"noto-sans-{code}-offer.woff2")
            more = manual - wanted - (set() if code in WHOLE else latin)
            css += face(f"Noto {code}", f"noto-sans-{code}.woff2") + face(f"Noto {code}", f"noto-sans-{code}-offer.woff2", offered)
            if more:  # The rule comes last: of two that have a character, a browser takes the later one.
                write(source, more, f"noto-sans-{code}-docs.woff2")
                css += face(f"Noto {code}", f"noto-sans-{code}-docs.woff2", more)
                has[f"{code}-docs"] = more
            if code in OWN_MARKS:
                css += face(f"Noto {code} marks", f"noto-sans-{code}.woff2", set(MARKS))
            has[code] = wanted
    (FONTS / "NotoSans-OFL.txt").write_bytes(b"\n\n".join(download(f"{name.split('/')[0]}/OFL.txt").strip() for name in dict.fromkeys(SOURCES.values())) + b"\n")
    (SITE / "src" / "fonts.css").write_text(css, "utf-8")
    characters = {name: "".join(sorted(chars)) for name, chars in has.items()}
    (SITE / "content" / "characters.json").write_text(json.dumps(characters, ensure_ascii=False, indent=1) + "\n", "utf-8")


if __name__ == "__main__":
    main()
