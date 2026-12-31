// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The scitt-server contributors
// The header's links and the documentation sidebar on a narrow screen. Where
// the sidebar sits above the page rather than beside it (52rem and narrower,
// the same width as in style.scss), the header's links and the sidebar's
// links are each folded behind one button, so the page's own content comes
// first. This script is loaded in the head without `defer`: it marks the
// document as scripted before the body is drawn, so the links are never
// drawn and then folded. Without JavaScript the class is never set, the
// buttons stay hidden, and the links are shown as they always were.
(function () {
  "use strict";
  var root = document.documentElement.classList;
  root.add("js");
  // A web font that was not there at the first paint stays out of this page
  // view, so nothing on the screen moves when it comes (Web fonts, style.scss).
  new PerformanceObserver(function (list, observer) {
    if (!list.getEntriesByName("first-contentful-paint").length) {
      return;
    }
    observer.disconnect();
    var loaded = [];
    document.fonts.forEach(function (face) {
      if (face.status === "loaded") {
        loaded.push(face.family.replace(/["']/g, ""));
      }
    });
    root.toggle("system-sans", loaded.indexOf("Inter") < 0);
    root.toggle("system-mono", loaded.indexOf("JetBrains Mono") < 0);
  }).observe({ type: "paint", buffered: true });
  var narrow = window.matchMedia("(max-width: 52rem)");
  // One button that folds the element `linksId`.
  function fold(toggleId, linksId) {
    var toggle = document.getElementById(toggleId);
    var links = document.getElementById(linksId);
    if (!toggle || !links) {
      return;
    }
    function set(open) {
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      links.classList.toggle("is-open", open);
    }
    toggle.hidden = false;
    set(false);
    toggle.addEventListener("click", function () {
      set(toggle.getAttribute("aria-expanded") !== "true");
    });
    // Escape closes the open links and returns the keyboard to the button.
    links.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && narrow.matches && toggle.getAttribute("aria-expanded") === "true") {
        set(false);
        toggle.focus();
      }
    });
    // A window widened past the breakpoint shows the links whatever the
    // button's state (style.scss); narrowed again, it starts folded.
    narrow.addEventListener("change", function () { set(false); });
  }
  function start() {
    fold("top-nav-toggle", "top-nav");
    fold("doc-nav-toggle", "doc-nav-links");
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
