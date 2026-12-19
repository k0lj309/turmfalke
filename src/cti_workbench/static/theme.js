// Runs before first paint so the page never flashes the wrong theme.
(function () {
  let theme;
  try { theme = JSON.parse(localStorage.getItem("ctiwb-prefs") || "{}").theme; } catch (e) {}
  if (!theme || theme === "auto") theme = matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
})();
