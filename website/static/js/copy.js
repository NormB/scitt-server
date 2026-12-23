// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
// A Copy button on each code block of the pages, so a command can be pasted
// without selecting it by hand. Each block is wrapped in a box the button
// sits in, at its top right. Without JavaScript, or without the
// clipboard (a page served over plain HTTP from another host), there is no
// button. The button says "Copied" for two seconds once the text is on the
// clipboard; it is a button, so a screen reader reads the new text.
(function () {
  "use strict";
  function start() {
    if (!navigator.clipboard || !window.isSecureContext) {
      return;
    }
    var blocks = document.querySelectorAll("pre > code");
    Array.prototype.forEach.call(blocks, function (code) {
      var pre = code.parentElement;
      if (pre.parentElement.classList.contains("code-wrap")) {
        return;
      }
      var wrap = document.createElement("div");
      wrap.className = "code-wrap";
      pre.parentElement.insertBefore(wrap, pre);
      wrap.appendChild(pre);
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
      wrap.appendChild(button);
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
