(function () {
  "use strict";
  var root = document.body.getAttribute("data-root") || "";
  var input = document.getElementById("search");
  var list = document.getElementById("results");
  var hide = document.getElementById("hide-internal");
  var selected = 0;

  try { hide.checked = localStorage.getItem("hide-internal") === "1"; } catch (e) {}
  hide.addEventListener("change", function () {
    try { localStorage.setItem("hide-internal", hide.checked ? "1" : "0"); } catch (e) {}
  });

  function score(row, query) {
    var name = row[0].toLowerCase(), full = row[1].toLowerCase(), wide = row[2].toLowerCase() + "." + full;
    var bare = name.replace(/^_+/, "");
    var rank = name === query || full === query || bare === query ? 0
      : name.indexOf(query) === 0 || bare.indexOf(query) === 0 ? 1
      : full.indexOf(query) === 0 ? 2
      : wide.indexOf(query) >= 0 ? 3 : -1;
    return rank < 0 ? -1 : rank * 2 + row[4];
  }

  function select(index) {
    var items = list.children;
    if (!items.length) { return; }
    selected = (index + items.length) % items.length;
    for (var i = 0; i < items.length; i++) {
      items[i].setAttribute("aria-selected", i === selected ? "true" : "false");
    }
    input.setAttribute("aria-activedescendant", items[selected].id);
    items[selected].scrollIntoView({ block: "nearest" });
  }

  function close() {
    list.hidden = true;
    input.setAttribute("aria-expanded", "false");
    input.removeAttribute("aria-activedescendant");
  }

  function search() {
    var query = input.value.trim().toLowerCase();
    list.textContent = "";
    if (!query) { close(); return; }
    var found = [];
    (window.SYMBOLS || []).forEach(function (row, index) {
      if (hide.checked && row[4]) { return; }
      var value = score(row, query);
      if (value >= 0) { found.push([value, index, row]); }
    });
    found.sort(function (a, b) { return a[0] - b[0] || a[1] - b[1]; });
    found.slice(0, 40).forEach(function (item, position) {
      var row = item[2];
      var entry = document.createElement("li");
      var link = document.createElement("a");
      var note = document.createElement("small");
      entry.id = "result-" + position;
      entry.setAttribute("role", "option");
      link.href = root + row[5];
      link.tabIndex = -1;
      link.textContent = row[1];
      note.textContent = row[3] + " in " + row[2];
      link.appendChild(note);
      link.addEventListener("click", function () { close(); });
      entry.appendChild(link);
      list.appendChild(entry);
    });
    if (!found.length) {
      var empty = document.createElement("li");
      empty.id = "result-none";
      empty.textContent = "No symbol matches.";
      list.appendChild(empty);
    }
    list.hidden = false;
    input.setAttribute("aria-expanded", "true");
    select(0);
  }

  input.parentNode.hidden = false;
  input.addEventListener("input", search);
  input.addEventListener("focus", search);
  input.addEventListener("keydown", function (event) {
    if (event.key === "ArrowDown") { event.preventDefault(); select(selected + 1); }
    else if (event.key === "ArrowUp") { event.preventDefault(); select(selected - 1); }
    else if (event.key === "Enter") {
      var item = list.children[selected];
      var link = item && item.querySelector("a");
      if (!list.hidden && link) { event.preventDefault(); close(); location.href = link.href; }
    } else if (event.key === "Escape") {
      if (list.hidden) { input.blur(); } else { input.value = ""; close(); }
    }
  });
  document.addEventListener("click", function (event) {
    if (!input.parentNode.contains(event.target)) { close(); }
  });
  document.addEventListener("keydown", function (event) {
    var tag = document.activeElement && document.activeElement.tagName;
    if (event.key === "/" && !event.ctrlKey && !event.metaKey && tag !== "INPUT" && tag !== "TEXTAREA") {
      event.preventDefault();
      input.focus();
      input.select();
    }
  });

  // Highlight in the sidebar the symbol being read.
  var links = {};
  Array.prototype.forEach.call(document.querySelectorAll('.sidebar section a[href^="#"]'), function (link) {
    links[link.getAttribute("href").slice(1)] = link;
  });
  var marks = Array.prototype.filter.call(document.querySelectorAll("main [id]"), function (node) {
    return Object.prototype.hasOwnProperty.call(links, node.id);
  });
  var current = null, waiting = false;
  function spy() {
    waiting = false;
    var found = null;
    for (var i = 0; i < marks.length; i++) {
      if (marks[i].offsetParent === null) { continue; }
      if (marks[i].getBoundingClientRect().top > 130) { break; }
      found = marks[i];
    }
    var link = found ? links[found.id] : null;
    if (link === current) { return; }
    if (current) { current.removeAttribute("aria-current"); }
    current = link;
    if (link) {
      link.setAttribute("aria-current", "location");
      var menu = document.getElementById("menu");
      if (getComputedStyle(menu).position === "sticky") {
        var top = link.offsetTop - menu.offsetTop;
        if (top < menu.scrollTop || top > menu.scrollTop + menu.clientHeight - 40) {
          menu.scrollTop = top - menu.clientHeight / 3;
        }
      }
    }
  }
  if (marks.length) {
    window.addEventListener("scroll", function () {
      if (!waiting) { waiting = true; window.requestAnimationFrame(spy); }
    }, { passive: true });
    spy();
  }

  // Highlight the edges of the module under the pointer or focus.
  Array.prototype.forEach.call(document.querySelectorAll(".node"), function (node) {
    var name = node.getAttribute("data-module");
    function toggle(on) {
      Array.prototype.forEach.call(document.querySelectorAll(".edge.from-" + name + ", .edge.to-" + name),
        function (edge) { edge.classList.toggle("active", on); });
    }
    node.addEventListener("mouseenter", function () { toggle(true); });
    node.addEventListener("mouseleave", function () { toggle(false); });
    node.addEventListener("focus", function () { toggle(true); });
    node.addEventListener("blur", function () { toggle(false); });
  });
}());
