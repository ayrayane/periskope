// Before the first paint: the theme picked in the header (light or dark) wins, else the system's, followed live. Prints are always light.
(function () {
  var root = document.documentElement, mq = matchMedia("(prefers-color-scheme: dark)");
  function stored() {
    try {
      return localStorage.getItem("periskope-theme");
    } catch {
      return null; // site storage blocked (private window, policy): the system's theme applies
    }
  }
  function apply(print) {
    var t = stored();
    t = print === true ? "light" : t === "light" || t === "dark" ? t : mq.matches ? "dark" : "light";
    root.dataset.theme = t;
    root.style.colorScheme = t;
  }
  apply();
  mq.addEventListener("change", apply);
  addEventListener("beforeprint", function () { apply(true); });
  addEventListener("afterprint", apply);
})();
