/* spamfilter 2.22 — the glass menu (data-skin="glass").
   Loaded in <head> after app.js. Places the grey shape on the current page,
   opens/closes the menu groups (closed by default, remembered here), shows the
   names beside the folded rail and magnifies its icons under a mouse. Every
   link, count and permission comes from the server's own menu (ui_kit._nav).
   Nothing here shows while another style is chosen; CSP: no inline styles in
   the markup, only style properties set from this file. */
(function () {
  "use strict";
  var root = document.documentElement, SF = window.SF;
  if (!SF || !SF.isGlass) return;
  var GROUPS_KEY = "spamfilter.glass.open";  // open groups (this browser)
  var PLACE_KEY = "spamfilter.glass.place";  // where the shape was on the last page (this tab)
  var side = null, list = null, shape = null, tip = null, dirty = false, springing = false;

  function $$(sel, box) { return Array.prototype.slice.call((box || document).querySelectorAll(sel)); }
  function read(store, key) { try { return JSON.parse(window[store].getItem(key)); } catch (e) { return null; } }
  function write(store, key, value) { try { window[store].setItem(key, JSON.stringify(value)); } catch (e) { /* private mode */ } }
  function wide() { return !window.matchMedia || window.matchMedia("(min-width: 760px)").matches; }
  function on() { return SF.isGlass() && !!list; }
  function rail() { return root.classList.contains("gl-rail"); }

  // ---------------------------------------------------------------- groups
  function openGroups() { var v = read("localStorage", GROUPS_KEY); return Array.isArray(v) ? v : []; }
  function setGroup(box, open) {
    box.toggleAttribute("data-closed", !open);
    var b = box.querySelector(".gl-head");
    if (b) b.setAttribute("aria-expanded", open ? "true" : "false");
  }
  function toggleGroup(box) {
    var key = box.getAttribute("data-nav-group"), open = box.hasAttribute("data-closed");
    var all = openGroups().filter(function (k) { return k !== key; });
    if (open) all.push(key);
    write("localStorage", GROUPS_KEY, all);
    setGroup(box, open);
    place("none");
  }

  // ---------------------------------------------------------------- the shape
  function target() {
    var link = list.querySelector(".nav-link.is-active");
    if (!link) return null;
    var box = link.closest(".nav-group[data-closed]");
    return box && !rail() ? box.querySelector(".gl-head") : link;
  }
  function offset(node) {  // inside the scrolling list
    var y = 0;
    while (node && node !== list) { y += node.offsetTop; node = node.offsetParent; }
    return y;
  }
  function move(top, end, how) {
    shape.setAttribute("data-move", how);
    shape.style.top = top + "px";
    shape.style.bottom = -end + "px";
  }
  function place(how) {
    if (!on()) return;
    var t = target();
    shape.hidden = !t || !t.offsetHeight;
    if (shape.hidden) return;
    var top = offset(t);
    move(top, top + t.offsetHeight, how || "none");
  }
  // Keeps up with layout changes, but never cuts a movement short.
  function follow() { if (!springing && shape.getAttribute("data-move") === "none") place("none"); }
  function remember() {
    if (!on() || shape.hidden) return;
    write("sessionStorage", PLACE_KEY, { top: parseFloat(shape.style.top), end: -parseFloat(shape.style.bottom),
      scroll: list.scrollTop, rail: rail() });
  }
  function first() {
    var was = read("sessionStorage", PLACE_KEY);
    if (was && typeof was.scroll === "number") list.scrollTop = was.scroll;
    place("none");
    var t = target();
    if (t) {
      var y = offset(t);
      if (y < list.scrollTop + 30) list.scrollTop = Math.max(0, y - 30);
      else if (y + t.offsetHeight > list.scrollTop + list.clientHeight - 30) list.scrollTop = y + t.offsetHeight + 30 - list.clientHeight;
    }
    // From the page before: start where the shape was and spring to the new place.
    var still = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!t || still || !was || typeof was.top !== "number" || was.rail !== rail() || shape.hidden) return;
    var top = parseFloat(shape.style.top), end = -parseFloat(shape.style.bottom);
    if (Math.abs(top - was.top) < 2) return;
    move(was.top, was.end, "none");
    void shape.offsetHeight;
    springing = true;
    requestAnimationFrame(function () { requestAnimationFrame(function () {
      springing = false;
      if (on()) move(top, end, top > was.top ? "down" : "up");
    }); });
  }

  // ---------------------------------------------------------------- the folded rail
  function settle() {
    $$(".nav-link", list).forEach(function (a) { a.style.removeProperty("--gl-m"); });
    shape.style.removeProperty("--gl-m");
  }
  function magnify(e) {
    if (!on() || !rail() || e.pointerType !== "mouse") return;
    $$(".nav-link", list).forEach(function (a) {
      var r = a.getBoundingClientRect(), d = Math.abs(e.clientY - (r.top + r.bottom) / 2) / 46;
      var m = d > 2.4 ? 1 : 1 + .2 * Math.exp(-d * d);
      a.style.setProperty("--gl-m", m.toFixed(3));
      if (a.classList.contains("is-active")) shape.style.setProperty("--gl-m", m.toFixed(3));
    });
  }
  function hideTip() { if (tip) { tip.remove(); tip = null; } }
  function name(node) {
    return node.getAttribute("data-tip") || node.getAttribute("aria-label") || node.getAttribute("title")
      || node.getAttribute("data-title") || "";
  }
  function showTip(e) {
    var t = on() && rail() && e.target.closest ? e.target.closest(".nav-link, .nav-help, .gl-status, .gl-search button, .nav-toggle, .me-btn, .look-btn") : null;
    if (!t || t.closest("details[open]")) { hideTip(); return; }
    var box = t.getBoundingClientRect(), text = name(t);
    // The glass name replaces the browser's own tooltip while the rail is folded.
    if (t.hasAttribute("title")) { t.setAttribute("data-title", t.getAttribute("title")); t.removeAttribute("title"); }
    hideTip();
    if (!text) return;
    tip = document.createElement("span");
    tip.className = "gl-tip";
    tip.setAttribute("aria-hidden", "true");
    tip.textContent = text;
    tip.style.top = (box.top + box.height / 2 - side.getBoundingClientRect().top) + "px";
    side.appendChild(tip);
  }

  // ---------------------------------------------------------------- refresh + search
  function refresh(button) {
    function go() {
      dirty = false;
      button.setAttribute("data-busy", "");
      remember();
      // A plain GET of the same address: a page shown after a form is never sent again.
      window.location.replace(window.location.pathname + window.location.search);
    }
    if (!dirty || !SF.confirm) { go(); return; }
    SF.confirm({ title: "Hent siden igen?", text: "Det, du har skrevet og ikke gemt, forsvinder.", label: "Hent igen" })
      .then(function (r) { if (r && r.ok) go(); });
  }
  function shortcut(e) {
    if (!on() || !wide()) return;
    var k = (e.ctrlKey || e.metaKey) && (e.key === "k" || e.key === "K");
    var slash = e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement || {}).tagName || "");
    var b = side.querySelector("[data-search-open]");
    if (!(k || slash) || !b || root.getAttribute("data-nav") === "top" || document.querySelector("dialog[open]")) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (!root.classList.contains("is-search-open")) b.click();
  }

  // Runs as soon as the menu is in the page, so the shape is placed before first paint.
  function init() {
    side = document.querySelector(".sidebar");
    list = side && side.querySelector(".nav");
    if (!list) return;
    var anchor = document.createElement("div");
    anchor.className = "gl-anchor gl-only";
    anchor.setAttribute("aria-hidden", "true");
    shape = document.createElement("span");
    shape.className = "gl-shape";
    shape.appendChild(document.createElement("b"));
    shape.appendChild(document.createElement("i"));
    anchor.appendChild(shape);
    list.insertBefore(anchor, list.firstChild);
    var opened = openGroups();
    $$(".nav-group[data-closed]", list).forEach(function (box) {
      if (opened.indexOf(box.getAttribute("data-nav-group")) >= 0) setGroup(box, true);
      box.querySelector(".gl-head").addEventListener("click", function () { toggleGroup(box); });
    });
    if (SF.isGlass()) first();
    if (window.ResizeObserver) {
      // Follows a group that folds in or out, and the fonts when they arrive.
      var ro = new ResizeObserver(follow);
      $$(".nav-group", list).forEach(function (box) { ro.observe(box); });
    }
    shape.addEventListener("transitionend", function (e) {
      if (e.target === shape && e.propertyName === "bottom") { shape.setAttribute("data-move", "none"); place("none"); }
    });
    list.addEventListener("pointermove", magnify);
    list.addEventListener("pointerleave", settle);
    list.addEventListener("scroll", hideTip, { passive: true });
    side.addEventListener("mouseover", showTip);
    side.addEventListener("focusin", showTip);
    ["mouseleave", "focusout", "mousedown"].forEach(function (ev) { side.addEventListener(ev, hideTip); });
    document.addEventListener("sf:look", function () {
      hideTip(); settle();
      $$("[data-title]", side).forEach(function (n) {
        if (!rail()) { n.setAttribute("title", n.getAttribute("data-title")); n.removeAttribute("data-title"); }
      });
      place("none");
    });
    window.addEventListener("pagehide", remember);
    window.addEventListener("pageshow", function (e) { if (e.persisted) place("none"); });
    window.addEventListener("resize", follow);
    var quick = side.querySelector("[data-gl-refresh]");
    if (quick) quick.addEventListener("click", function () { refresh(quick); });
    document.addEventListener("input", function (e) {
      var f = e.target && e.target.form;
      if (f && (f.method || "").toLowerCase() === "post") dirty = true;
    });
    document.addEventListener("submit", function () { dirty = false; }, true);
    document.addEventListener("keydown", shortcut, true);
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && root.classList.contains("gl-peek")) SF.setPeek(false);
    });
    document.addEventListener("mousedown", function (e) {
      if (root.classList.contains("gl-peek") && !side.contains(e.target)) SF.setPeek(false);
    });
  }
  if (document.querySelector(".main-col")) { init(); return; }
  var seen = new MutationObserver(function () {
    if (!document.querySelector(".main-col")) return;
    seen.disconnect();
    init();
  });
  seen.observe(root, { childList: true, subtree: true });
  document.addEventListener("DOMContentLoaded", function () {
    seen.disconnect();
    if (!list) init();
  });
})();
