// The copy buttons: data-copy names the element whose text is copied; without a
// name it is the one before the button. A button with a text says that it is
// done, one with an icon changes the icon.
{
  const status = document.createElement("div");
  status.className = "hidden";
  status.setAttribute("role", "status");
  document.body.append(status);

  for (const button of document.querySelectorAll("[data-copy]")) {
    const source = document.getElementById(button.dataset.copy) ?? button.previousElementSibling;
    const label = button.textContent;
    let timer;
    const done = (is) => {
      button.toggleAttribute("data-copied", is);
      if (label) button.textContent = is ? button.dataset.done : label;
      status.textContent = is ? button.dataset.done : "";
    };
    button.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(source.textContent.trim());
      } catch {
        // No permission: select the text, so that the keyboard can copy it.
        getSelection().selectAllChildren(source);
        return;
      }
      clearTimeout(timer);
      done(true);
      timer = setTimeout(done, 2000, false);
    });
  }
}
