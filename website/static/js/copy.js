// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
// A Copy button on each code block of the pages, so a command can be pasted
// without selecting it by hand. It is in the bar above the code, and a block
// without a label gets a bar for it. What a command prints has no button.
// Without JavaScript, or without the
// clipboard (a page served over plain HTTP from another host), there is no
// button. The button says "Copied" for two seconds once the text is on the
// clipboard; it is a button, so a screen reader reads the new text.
(function () {
  "use strict";
  function start() {
    if (!navigator.clipboard || !window.isSecureContext) {
      return;
    }
    var blocks = document.querySelectorAll(".code:not(.output) > pre > code");
    Array.prototype.forEach.call(blocks, function (code) {
      var pre = code.parentElement;
      var bar = pre.previousElementSibling;
      if (!bar) {
        bar = document.createElement("div");
        bar.className = "code-bar";
        pre.parentElement.insertBefore(bar, pre);
      }
      var button = document.createElement("button");
      button.type = "button";
      button.className = "copy";
      button.textContent = "Copy";
      var timer = null;
      button.addEventListener("click", function () {
        navigator.clipboard.writeText(code.innerText.replace(/\n$/, "")).then(function () {
          button.textContent = "Copied";
          clearTimeout(timer);
          timer = setTimeout(function () {
            button.textContent = "Copy";
          }, 2000);
        }, function () {
          button.textContent = "Failed";
        });
      });
      bar.appendChild(button);
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
