# /// script
# requires-python = ">=3.13"
# dependencies = ["fonttools[woff]==4.69.1"]
# ///
"""Make the Chinese fonts of the site: Noto Sans SC with only the characters of content/zh.json.

    uv run --script fonts.py

Run it when a Chinese text got a character the font does not have; build.mjs
says so. The characters go into content/zh-characters.txt, which the build
checks the texts against.

Two files: the name of the language, which every page shows, and the rest,
which a browser fetches for Chinese text only.
"""

import json
import tempfile
import urllib.request
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

SITE = Path(__file__).parent
FONTS = SITE / "public" / "assets" / "fonts"
SOURCE = "https://github.com/google/fonts/raw/a85815a42757630ce188fdad368c2dfc444d4773/ofl/notosanssc/"
# Punctuation a small change of the text is likely to need.
PUNCTUATION = "，。、；：？！“”‘’（）《》—…"


def download(name: str) -> bytes:
    with urllib.request.urlopen(SOURCE + name, timeout=120) as answer:
        return answer.read()


def write(source: Path, characters: set[str], name: str) -> None:
    font = TTFont(source)
    options = subset.Options(flavor="woff2", layout_features=["kern", "palt", "locl", "ccmp"], hinting=False)
    subsetter = subset.Subsetter(options)
    subsetter.populate(text="".join(sorted(characters)))
    subsetter.subset(font)
    lacking = characters - {chr(c) for c in font.getBestCmap()}
    if lacking:
        raise SystemExit(f"Noto Sans SC has no {''.join(sorted(lacking))}")
    # The weights of the stylesheet: 400 for text, 640 for headings.
    font = instancer.instantiateVariableFont(font, {"wght": (400, 640)})
    font.flavor = "woff2"
    font.save(FONTS / name)
    print(f"{name}: {len(characters)} characters, {(FONTS / name).stat().st_size / 1024:.0f} KB")


def main() -> None:
    texts = json.loads((SITE / "content" / "zh.json").read_text("utf-8"))
    # Latin letters come from Atkinson, except the quotation marks, which are Chinese ones here.
    wanted = {c for text in texts.values() for c in text if c > "\u2e7f"} | set(PUNCTUATION)
    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "NotoSansSC.ttf"
        source.write_bytes(download("NotoSansSC%5Bwght%5D.ttf"))
        write(source, set(texts["name"]), "noto-sans-sc-name.woff2")
        write(source, wanted, "noto-sans-sc-site.woff2")
    (FONTS / "NotoSansSC-OFL.txt").write_bytes(download("OFL.txt"))
    (SITE / "content" / "zh-characters.txt").write_text("".join(sorted(wanted)) + "\n", "utf-8")


if __name__ == "__main__":
    main()
