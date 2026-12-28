// Apply the saved theme before the first paint, so that the page does not flash in the
// other one. A file of its own, because the server's policy runs no inline script.
(function () {
  try {
    var stored = localStorage.getItem("evidentia-theme");
    var dark = stored
      ? stored === "dark"
      : window.matchMedia("(prefers-color-scheme: dark)").matches;
    if (dark) document.documentElement.classList.add("dark");
  } catch {
    /* localStorage or matchMedia unavailable: stay light. */
  }
})();
