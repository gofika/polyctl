// The search of the documentation, and the mark in the menu at the section
// that is being read.
{
  const dialog = document.querySelector("dialog.search");
  const input = dialog.querySelector("input");
  const list = dialog.querySelector("ul");
  const state = dialog.querySelector(".state");
  const { index: address, base, found, none, failed, same } = dialog.dataset;
  const SHOWN = 20;

  /** The text without what a search should not depend on: capitals, accents, voice marks. */
  const BASE = { ı: "i", đ: "d", ł: "l", ø: "o", ß: "ss" };
  const fold = (text) => text.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase().replace(/[ıđłøß]/g, (c) => BASE[c]);
  const SCRIPT = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u;
  const LETTER = /[\p{L}\p{N}]/u;

  // Words people search for -> the word the documentation has for it.
  const SAME = new Map(same.split(",").map((pair) => pair.split("=").map((word) => fold(word.trim()))));

  /** The words of a query. Chinese and Japanese put no spaces between them. */
  function split(query) {
    const own = new RegExp(`(${[...SAME.keys()].join("|")})`); // The browser may cut these in two.
    const segments = new Intl.Segmenter(document.documentElement.lang, { granularity: "word" });
    return [
      ...new Set(
        query
          .split(/\s+/)
          .flatMap((part) => (SCRIPT.test(part) ? part.split(own).flatMap((piece) => (SAME.has(piece) ? [piece] : Array.from(segments.segment(piece)).filter((s) => s.isWordLike).map((s) => s.segment))) : [part]))
          .filter((word) => !/^\p{Script=Hiragana}$/u.test(word)) // A particle
          .map((word) => fold(word).replace(/^["'“”‘’(]+|["'“”‘’).,;:?!…]+$/g, ""))
          .filter((word, i, all) => word && (all.length === 1 || !/^[a-z]$/.test(word))),
      ),
    ];
  }

  /**
   * How often a word is in a folded text, as a number that says how well it fits:
   * a whole word is 1, the start of a longer one 0.7, a part inside of one 0.2.
   */
  function count(text, word) {
    const free = SCRIPT.test(word);
    let sum = 0;
    for (let at = text.indexOf(word); at >= 0; at = text.indexOf(word, at + word.length)) {
      const starts = free || !at || !LETTER.test(text[at - 1]) || !LETTER.test(word[0]);
      const ends = free || !LETTER.test(text[at + word.length] ?? " ") || !LETTER.test(word.at(-1));
      if (starts) sum += ends ? 1 : word.length > 2 ? 0.7 : 0.1;
      else if (word.length > 2) sum += 0.2;
    }
    return sum;
  }

  let index; // Every section, once it is loaded.
  const load = () =>
    (index ??= fetch(address)
      .then((answer) => (answer.ok ? answer.json() : Promise.reject(new Error(answer.status))))
      .then((pages) =>
        pages.flatMap(({ address, name, sections }) =>
          sections.map(([id, heading, path, text]) => ({
            href: base + address + (id && `#${id}`),
            heading,
            where: id ? [name, path].filter(Boolean).join(" / ") : "",
            text,
            folded: [fold(heading), fold(`${name} ${path}`), fold(text)],
          })),
        ),
      )
      .catch((error) => {
        index = undefined; // Try again with the next letter.
        throw error;
      }));

  function search(all, query) {
    const phrase = fold(query.trim());
    const words = split(query).map((word) => {
      // An ending the documentation does not have, or a slip: take letters off until something is found.
      for (let part = word; ; part = part.slice(0, -1)) {
        const other = [...SAME].find(([own]) => part.startsWith(own))?.[1];
        const hits = all.map((s) => s.folded.map((text) => (other ? Math.max(count(text, part) / 2, count(text, other)) : count(text, part))));
        const rare = hits.filter((h) => h.some(Boolean)).length;
        if (rare) return { parts: other ? [part, other] : [part], hits, weight: Math.log(1 + all.length / rare) };
        if (part.length <= Math.max(3, word.length * 0.6)) return { parts: [], hits, weight: Math.log(1 + all.length) };
      }
    });
    const most = words.reduce((sum, w) => sum + w.weight, 0);
    const results = all.flatMap((section, i) => {
      let score = 0;
      let matched = 0;
      let covered = 0;
      for (const { hits, weight } of words) {
        const [heading, path, text] = hits[i];
        const points = 12 * Math.min(1, heading) + 5 * Math.min(1, path) + (text ? 2 * Math.min(1, text) + Math.log2(1 + text) : 0);
        score += points * weight;
        if (points) {
          matched += weight;
          covered++;
        }
      }
      if (!score) return [];
      if (words.length > 1 || SCRIPT.test(phrase)) score += section.folded[0].includes(phrase) ? 20 : section.folded[2].includes(phrase) ? 10 : 0;
      if (section.folded[0] === phrase) score += 20;
      return covered >= words.length / 2 ? [{ section, score: score * (matched / most) ** 2 }] : [];
    });
    results.sort((a, b) => b.score - a.score);
    return { words: words.flatMap((w) => w.parts), results: results.map((r) => r.section) };
  }

  /** The text with the words marked in it. length: only the part of about that length where the first of them is. */
  function marked(text, words, length = Infinity) {
    const letters = Array.from(text.normalize("NFC"));
    const from = []; // Position in the folded text -> letter
    let folded = "";
    letters.forEach((letter, i) => {
      const own = fold(letter);
      for (let n = 0; n < own.length; n++) from.push(i);
      folded += own;
    });
    const marks = new Uint8Array(letters.length);
    let first = -1;
    for (const word of words)
      for (let at = folded.indexOf(word); at >= 0; at = folded.indexOf(word, at + word.length)) {
        const starts = SCRIPT.test(word) || !at || !LETTER.test(folded[at - 1]) || !LETTER.test(word[0]);
        if (!starts && word.length < 3) continue;
        const to = from[at + word.length - 1];
        for (let i = from[at]; i <= to; i++) marks[i] = 1;
        if (starts && (first < 0 || from[at] < first)) first = from[at];
      }
    let start = letters.length <= length ? 0 : Math.max(0, first - Math.round(length / 4));
    if (start) {
      const space = letters.indexOf(" ", start);
      if (space >= 0 && space < first) start = space + 1;
    }
    const end = Math.min(letters.length, start + length);
    const out = [start ? "…" : ""];
    for (let i = start; i < end; ) {
      let to = i;
      while (to < end && marks[to] === marks[i]) to++;
      const part = letters.slice(i, to).join("");
      if (marks[i]) {
        const mark = document.createElement("mark");
        mark.textContent = part;
        out.push(mark);
      } else out.push(part);
      i = to;
    }
    if (end < letters.length) out.push("…");
    return out;
  }

  const element = (name, className, ...children) => {
    const made = document.createElement(name);
    if (className) made.className = className;
    made.append(...children);
    return made;
  };

  async function show() {
    const query = input.value;
    if (!query.trim()) {
      list.replaceChildren();
      state.textContent = "";
      return;
    }
    let all;
    try {
      all = await load();
    } catch {
      list.replaceChildren();
      state.textContent = failed;
      return;
    }
    if (query !== input.value) return; // Another letter came while it loaded.
    const { words, results } = search(all, query);
    const wide = SCRIPT.test(document.querySelector("main").textContent.slice(0, 400));
    list.replaceChildren(
      ...results.slice(0, SHOWN).map(({ href, heading, where, text }) => {
        const link = element("a", "", element("strong", "", ...marked(heading, words)), ...(where ? [element("span", "where", where)] : []), element("span", "part-of", ...marked(text, words, wide ? 80 : 150)));
        link.href = href;
        return element("li", "", link);
      }),
    );
    list.scrollTop = 0;
    state.textContent = results.length ? found.replace("{n}", results.length > SHOWN ? `${SHOWN}+` : results.length) : none;
  }

  const open = () => {
    if (dialog.open) return;
    load().catch(() => {}); // show() says so when it fails.
    dialog.showModal();
    input.select();
  };
  document.querySelector(".find").addEventListener("click", open);
  document.addEventListener("keydown", (e) => {
    const typing = e.target.closest?.("input, select, textarea, [contenteditable]");
    if ((e.key === "k" && (e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey) || (e.key === "/" && !typing && !e.metaKey && !e.ctrlKey && !e.altKey)) {
      e.preventDefault();
      open();
    }
  });
  input.addEventListener("input", show);
  dialog.querySelector(".close").addEventListener("click", () => dialog.close());
  // The arrow keys go through the results; Enter in the field opens the first.
  dialog.addEventListener("keydown", (e) => {
    const links = [...list.querySelectorAll("a")];
    if (e.isComposing || !links.length) return; // Enter and the arrows belong to the input method.
    const at = links.indexOf(document.activeElement);
    if (e.key === "ArrowDown") links[Math.min(at + 1, links.length - 1)].focus();
    else if (e.key === "ArrowUp" && at >= 0) (links[at - 1] ?? input).focus();
    else if (e.key === "Enter" && at < 0 && document.activeElement === input) links[0].click();
    else return;
    e.preventDefault();
  });
  // A result on this page changes no more than the place in it.
  list.addEventListener("click", (e) => {
    if (e.target.closest("a") && !e.metaKey && !e.ctrlKey && !e.shiftKey) dialog.close();
  });
  // Browsers without closedby (Safari): a click that starts and ends beside the dialog closes it.
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    const outside = (e) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressed = false;
    dialog.addEventListener("pointerdown", (e) => (pressed = outside(e)));
    dialog.addEventListener("pointerup", (e) => pressed && outside(e) && dialog.close());
  }
}

{
  const menus = [...document.querySelectorAll(".contents, .contents-small nav")];
  const small = document.querySelector(".contents-small");
  const headings = [...document.querySelectorAll("main :is(h2, h3)[id]")];
  const links = new Map(headings.map((h) => [h, menus.flatMap((menu) => [...menu.querySelectorAll(`a[href="#${CSS.escape(h.id)}"]`)])]));
  let current;
  function mark() {
    const line = innerHeight / 4;
    const bottom = scrollY > 0 && scrollY + innerHeight >= document.documentElement.scrollHeight - 2;
    const now = bottom ? headings.at(-1) : headings.findLast((h) => h.getBoundingClientRect().top <= line);
    if (now === current) return;
    for (const link of links.get(current) ?? []) link.removeAttribute("aria-current");
    current = now;
    for (const link of links.get(now) ?? []) {
      link.setAttribute("aria-current", "location");
      // Keep it in sight in the menu, without moving the page.
      const menu = link.closest(".contents, .contents-small nav");
      const [box, own] = [menu.getBoundingClientRect(), link.getBoundingClientRect()];
      if (own.top < box.top + 40 || own.bottom > box.bottom - 40) menu.scrollTop += own.top - box.top - box.height / 2;
    }
  }
  let waiting = false;
  const soon = () => {
    if (waiting) return;
    waiting = true;
    requestAnimationFrame(() => {
      waiting = false;
      mark();
    });
  };
  addEventListener("scroll", soon, { passive: true });
  addEventListener("resize", soon);
  small.addEventListener("toggle", () => {
    current = undefined;
    mark();
  });
  mark();

  // On a phone the menu lies over the page: it closes when it has done its work.
  small.addEventListener("click", (e) => {
    if (e.target.closest("a")) small.open = false;
  });
  document.addEventListener("click", (e) => {
    if (small.open && !small.contains(e.target)) small.open = false;
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || !small.open || document.querySelector("dialog[open]")) return;
    small.open = false;
    small.firstElementChild.focus();
  });
}
