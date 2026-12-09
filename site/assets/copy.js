// Adds a copy button to each command block on the install guide. The labels come
// from data-copy and data-copied on <main>, so each language page keeps its own words.
(function () {
  function flash(button, label) {
    var original = button.textContent;
    button.textContent = label;
    window.setTimeout(function () {
      button.textContent = original;
    }, 1500);
  }

  function fallback(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand("copy");
    } finally {
      document.body.removeChild(area);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var main = document.querySelector("main[data-copy]");
    if (!main) {
      return;
    }
    var blocks = main.querySelectorAll(".cmd pre");
    for (var i = 0; i < blocks.length; i++) {
      var button = document.createElement("button");
      button.type = "button";
      button.className = "copy";
      button.textContent = main.getAttribute("data-copy");
      button.addEventListener("click", function (event) {
        var target = event.currentTarget;
        var text = target.parentNode.querySelector("pre").textContent;
        var done = main.getAttribute("data-copied");
        if (navigator.clipboard && window.isSecureContext) {
          navigator.clipboard.writeText(text).then(
            function () {
              flash(target, done);
            },
            function () {
              fallback(text);
              flash(target, done);
            }
          );
        } else {
          fallback(text);
          flash(target, done);
        }
      });
      blocks[i].parentNode.appendChild(button);
    }
  });
})();
