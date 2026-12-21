// Offers the page in the visitor's language: a strip above the header with a
// choice, never a redirect. A language chosen in the header or in the strip, or
// closing the strip, is remembered in this browser only.
//
// Runs where the strip goes, before the rest of the page is there: the page is
// drawn with it and does not move down later.
(() => {
  const HINTS = {};
  const KEY = "language";
  const remember = (code) => {
    try {
      localStorage.setItem(KEY, code);
    } catch {
      // The choice lasts for this page only.
    }
  };
  document.addEventListener("click", (e) => {
    const link = e.target.closest?.("[data-language]");
    if (link) remember(link.dataset.language);
  });
  try {
    if (localStorage.getItem(KEY)) return;
  } catch {
    // No storage: offer it.
  }
  const here = document.documentElement.lang.split("-")[0];
  const wanted = navigator.languages.map((tag) => tag.split("-")[0]).find((code) => HINTS[code]) ?? "en";
  if (wanted === here) return;

  const { lang, text, go, close } = HINTS[wanted];
  const make = (name, properties, ...children) => {
    const element = Object.assign(document.createElement(name), properties);
    element.append(...children);
    return element;
  };
  const languages = Object.entries(HINTS).map(([code, hint]) => make("option", { value: code, lang: hint.lang, selected: code === wanted }, hint.name));
  const choice = make("select", { id: "hint-language", name: "language", autocomplete: "off" }, ...languages);
  const form = make("form", {}, make("label", { htmlFor: choice.id }, text), make("span", { className: "pick" }, choice), make("button", { className: "go" }, go));
  const shut = make("button", { type: "button", className: "close", ariaLabel: close }, "×");
  const strip = make("aside", { className: "hint", lang, ariaLabel: text }, make("div", {}, form, shut));
  strip.firstChild.dataset.nosnippet = "";

  const stay = () => {
    remember(here);
    strip.remove();
  };
  shut.addEventListener("click", stay);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (choice.value === here) return stay();
    remember(choice.value);
    // The addresses of this page in the other languages are in its head.
    location.assign(new URL(document.querySelector(`link[hreflang="${HINTS[choice.value].lang}"]`).href).pathname);
  });
  document.currentScript.after(strip);
})();
