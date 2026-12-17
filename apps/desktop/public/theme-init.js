(function () {
  try {
    var stored = window.localStorage.getItem("sakrypt.theme");
    var mode = stored === "light" || stored === "dark" || stored === "auto" ? stored : "dark";
    var resolved = mode;
    if (mode === "auto") {
      resolved = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
        ? "light"
        : "dark";
    }
    document.documentElement.setAttribute("data-theme", resolved);
    document.documentElement.style.colorScheme = resolved;
  } catch (_err) {
    document.documentElement.setAttribute("data-theme", "dark");
    document.documentElement.style.colorScheme = "dark";
  }
})();
