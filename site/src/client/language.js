// Offers the page in the visitor's language: a small bar with a link, never a
// redirect. A language chosen in the header or in the bar, or closing the bar,
// is remembered in this browser only.
(() => {
  const HINTS = {};
  const KEY = "language";
  const links = new Map(Array.from(document.querySelectorAll("[data-language]"), (a) => [a.dataset.language, a]));
  const here = document.documentElement.lang.split("-")[0];
  const remember = (code) => {
    try {
      localStorage.setItem(KEY, code);
    } catch {
      // The choice lasts for this page only.
    }
  };
  for (const [code, link] of links) link.addEventListener("click", () => remember(code));
  try {
    if (localStorage.getItem(KEY)) return;
  } catch {
    // No storage: offer it.
  }
  const wanted = navigator.languages.map((tag) => tag.split("-")[0]).find((code) => HINTS[code]) ?? "en";
  if (wanted === here || !links.has(wanted)) return;

  const [view, close] = HINTS[wanted];
  const bar = document.createElement("aside");
  const inner = document.createElement("div");
  const link = document.createElement("a");
  const button = document.createElement("button");
  bar.className = "hint";
  bar.lang = links.get(wanted).lang;
  bar.setAttribute("aria-label", view);
  inner.dataset.nosnippet = "";
  link.href = links.get(wanted).getAttribute("href");
  link.hreflang = bar.lang;
  link.textContent = view;
  link.addEventListener("click", () => remember(wanted));
  button.type = "button";
  button.setAttribute("aria-label", close);
  button.textContent = "×";
  button.addEventListener("click", () => {
    remember(here);
    bar.remove();
  });
  inner.append(link, button);
  bar.append(inner);
  document.body.append(bar);
})();
