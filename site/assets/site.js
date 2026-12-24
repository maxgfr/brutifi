/* BrutiFi site — progressive enhancement only.
   The page is fully usable without JavaScript. This script adds a copy
   button to each command block; the commands themselves stay selectable. */
(function () {
  "use strict";

  if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
    return;
  }

  var blocks = document.querySelectorAll(".cmd");

  Array.prototype.forEach.call(blocks, function (block) {
    var caption = block.querySelector("figcaption");
    var code = block.querySelector("pre");
    if (!caption || !code) {
      return;
    }

    var button = document.createElement("button");
    button.type = "button";
    button.className = "copy-btn";
    button.textContent = "Copy";

    var label = caption.textContent.trim();
    button.setAttribute("aria-label", label ? "Copy command: " + label : "Copy command");

    button.addEventListener("click", function () {
      var text = code.innerText.replace(/\s+$/, "");
      navigator.clipboard.writeText(text).then(
        function () {
          button.textContent = "Copied";
          button.dataset.state = "done";
          window.setTimeout(function () {
            button.textContent = "Copy";
            delete button.dataset.state;
          }, 2000);
        },
        function () {
          button.textContent = "Press ⌘C";
        }
      );
    });

    caption.appendChild(button);
  });
})();
