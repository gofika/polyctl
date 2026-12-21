// Copy buttons, the install tabs and the examples of the home page.

const status = document.createElement("div");
status.className = "hidden";
status.setAttribute("role", "status");
document.body.append(status);

for (const button of document.querySelectorAll("[data-copy]")) {
  const label = button.textContent;
  let timer;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent);
    } catch {
      // No permission: select the command, so that the keyboard can copy it.
      getSelection().selectAllChildren(document.getElementById(button.dataset.copy));
      return;
    }
    clearTimeout(timer);
    button.textContent = button.dataset.done;
    status.textContent = button.dataset.done;
    timer = setTimeout(() => {
      button.textContent = label;
      status.textContent = "";
    }, 2000);
  });
}

/** Tabs with the keys of the ARIA pattern. show(tab, byPerson) displays the panel. */
function tabs(list, show) {
  const all = [...list.querySelectorAll("[role=tab]")];
  const select = (tab, byPerson) => {
    for (const t of all) {
      t.setAttribute("aria-selected", t === tab);
      t.tabIndex = t === tab ? 0 : -1;
    }
    if (byPerson) tab.scrollIntoView({ block: "nearest", inline: "nearest", container: "nearest" });
    show(tab, all, byPerson);
  };
  list.addEventListener("click", (e) => {
    const tab = e.target.closest("[role=tab]");
    if (tab) select(tab, true);
  });
  list.addEventListener("keydown", (e) => {
    const at = all.indexOf(e.target);
    const to = { ArrowRight: at + 1, ArrowDown: at + 1, ArrowLeft: at - 1, ArrowUp: at - 1, Home: 0, End: -1 }[e.key];
    if (at < 0 || to === undefined) return;
    e.preventDefault();
    const tab = all.at(to % all.length);
    tab.focus();
    select(tab, true);
  });
  return { all, select };
}

const panel = (tab) => document.getElementById(tab.dataset.panel);

for (const box of document.querySelectorAll("[data-tabs]")) {
  const { all, select } = tabs(box.querySelector("[role=tablist]"), (tab, list) => {
    for (const t of list) panel(t).hidden = t !== tab;
  });
  const system = navigator.userAgentData?.platform ?? navigator.userAgent;
  const usual = /win/i.test(system) && !/darwin/i.test(system) ? "way-ps" : /linux/i.test(system) && !/android/i.test(system) ? "way-sh" : "";
  const tab = all.find((t) => t.id === usual);
  if (tab) select(tab, false);
}

// The examples play one after the other while they are on the screen. Choosing
// one stops the round and plays that one.
for (const box of document.querySelectorAll("[data-demos]")) {
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const wires = [...box.querySelectorAll("[data-platform]")];
  const sockets = [...box.querySelectorAll("[data-account]")];
  const HOLD = 7500;
  let timer;
  let chosen = false;
  let visible = false;

  const { all, select } = tabs(box.querySelector("[role=tablist]"), (tab, list, byPerson) => {
    chosen ||= byPerson;
    const hits = tab.dataset.hits.split(" ");
    box.classList.remove("play");
    for (const s of sockets) s.toggleAttribute("data-lit", hits.includes(s.dataset.account));
    const rows = [...new Set(sockets.map((s) => s.dataset.account.split("/")[0]))];
    for (const w of wires) w.dataset.from = rows.findIndex((r) => hits.includes(`${r}/${w.dataset.platform}`)) + 1;
    for (const t of list) panel(t).inert = t !== tab;
    if (!still.matches) {
      void box.offsetWidth; // Restarts the animations.
      box.classList.add("play");
    }
    wait();
  });

  function wait() {
    clearTimeout(timer);
    if (chosen || !visible || document.hidden || still.matches) return;
    timer = setTimeout(() => {
      const at = all.findIndex((t) => t.getAttribute("aria-selected") === "true");
      select(all[(at + 1) % all.length], false);
    }, HOLD);
  }

  new IntersectionObserver(([entry]) => {
    const before = visible;
    visible = entry.isIntersecting;
    if (visible && !before && !box.classList.contains("play") && !still.matches) select(all[0], false);
    else wait();
  }, { threshold: 0.35 }).observe(box);
  document.addEventListener("visibilitychange", wait);
  still.addEventListener("change", wait);
}
