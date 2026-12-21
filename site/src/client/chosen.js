// Only on the addresses without a language: goes on to the language this
// visitor chose before. Nobody is redirected on a guess.
try {
  const chosen = localStorage.getItem("language");
  if (chosen && chosen !== "en") location.replace(`/${chosen}${location.pathname}${location.search}${location.hash}`);
} catch {
  // Without storage there is no choice to follow.
}
