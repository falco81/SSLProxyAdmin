// Runs before the first paint so the saved theme and language do not flash. Dark is the default.
try {
  document.documentElement.dataset.theme = localStorage.theme === "light" || localStorage.theme === "auto" && matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.lang = localStorage.lang || (/^(cs|sk)/.test(navigator.language) ? "cs" : "en");
} catch (e) { /* storage is blocked, keep the defaults */ }
