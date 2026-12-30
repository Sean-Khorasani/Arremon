(() => {
  "use strict";
  const root = document.body.dataset.root || "./";
  const rootUrl = (p) => (root + p).replace(/([^:]\/)\/+/g, "$1");

  // Theme toggle
  const themeBtn = document.getElementById("theme-toggle");
  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const cur = document.documentElement.dataset.theme;
      const next = cur === "light" ? "dark" : "light";
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem("arremon-theme", next); } catch (e) {}
    });
  }

  // Mobile navigation
  const navToggle = document.querySelector(".nav-toggle");
  const nav = document.getElementById("primary-nav");
  if (navToggle && nav) {
    navToggle.addEventListener("click", () => {
      const open = nav.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  // Copy buttons on code blocks
  document.querySelectorAll(".code-block").forEach((block) => {
    const pre = block.querySelector("pre");
    if (!pre) return;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy-btn";
    btn.textContent = "Copy";
    btn.setAttribute("aria-label", "Copy code");
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(pre.innerText);
        btn.textContent = "Copied";
      } catch (e) {
        btn.textContent = "Select manually";
      }
      setTimeout(() => { btn.textContent = "Copy"; }, 1400);
    });
    block.appendChild(btn);
  });

  // Search
  const dialog = document.getElementById("search-dialog");
  const input = document.getElementById("search-input");
  const resultsEl = document.getElementById("search-results");
  const openBtn = document.getElementById("search-open");
  let indexPromise = null;
  let active = -1;
  let current = [];

  function loadIndex() {
    if (!indexPromise) {
      indexPromise = fetch(rootUrl("search-index.json"), { cache: "no-store" })
        .then((r) => r.ok ? r.json() : [])
        .catch(() => []);
    }
    return indexPromise;
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  }

  function score(entry, terms) {
    const title = (entry.title || "").toLowerCase();
    const summary = (entry.summary || "").toLowerCase();
    const tags = (entry.tags || []).join(" ").toLowerCase();
    const text = (entry.text || "").toLowerCase();
    const url = (entry.url || "").toLowerCase();
    let total = 0;
    for (const t of terms) {
      let s = 0;
      if (title.includes(t)) s += 30;
      if (title.startsWith(t)) s += 10;
      if (summary.includes(t)) s += 12;
      if (tags.includes(t)) s += 10;
      if (url.includes(t)) s += 6;
      const pos = text.indexOf(t);
      if (pos !== -1) s += 3;
      if (s === 0) return 0;
      total += s;
    }
    return total;
  }

  function snippet(entry, terms) {
    const text = entry.summary || entry.text || "";
    if (!text) return "";
    const lower = text.toLowerCase();
    let idx = -1;
    for (const t of terms) {
      const i = lower.indexOf(t);
      if (i !== -1 && (idx === -1 || i < idx)) idx = i;
    }
    if (idx === -1) idx = 0;
    const start = Math.max(0, idx - 60);
    const piece = text.slice(start, start + 190);
    return (start > 0 ? "…" : "") + piece + (start + 190 < text.length ? "…" : "");
  }

  function renderResults(items, terms) {
    current = items;
    active = items.length ? 0 : -1;
    if (!items.length) {
      resultsEl.innerHTML = '<div class="search-empty">No matching pages. Try a broader term.</div>';
      return;
    }
    resultsEl.innerHTML = items.map((entry, i) => {
      const href = rootUrl(entry.url || "");
      return `<a class="search-item${i === 0 ? " active" : ""}" role="option" href="${escapeHtml(href)}" data-index="${i}">
        <div class="si-title">${escapeHtml(entry.title)}</div>
        <div class="si-path">${escapeHtml(entry.url || "/")}</div>
        <div class="si-snippet">${escapeHtml(snippet(entry, terms))}</div>
      </a>`;
    }).join("");
  }

  function setActive(i) {
    const nodes = resultsEl.querySelectorAll(".search-item");
    if (!nodes.length) return;
    active = (i + nodes.length) % nodes.length;
    nodes.forEach((n, idx) => n.classList.toggle("active", idx === active));
    const node = nodes[active];
    if (node) node.scrollIntoView({ block: "nearest" });
  }

  async function runSearch() {
    const q = (input.value || "").trim().toLowerCase();
    if (!q) {
      resultsEl.innerHTML = '<div class="search-empty">Type to search docs, tutorials, comparisons, examples and posts.</div>';
      current = [];
      return;
    }
    const terms = q.split(/\s+/).filter(Boolean);
    const index = await loadIndex();
    const scored = [];
    for (const entry of index) {
      const s = score(entry, terms);
      if (s > 0) scored.push([s, entry]);
    }
    scored.sort((a, b) => b[0] - a[0]);
    renderResults(scored.slice(0, 16).map((x) => x[1]), terms);
  }

  function openSearch() {
    if (!dialog) return;
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
    input.focus();
    input.select();
    if (!input.value) runSearch();
  }
  function closeSearch() {
    if (!dialog) return;
    if (typeof dialog.close === "function") dialog.close();
    else dialog.removeAttribute("open");
  }

  if (dialog && input && resultsEl) {
    if (openBtn) openBtn.addEventListener("click", openSearch);
    let timer = null;
    input.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(runSearch, 70);
    });
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { e.preventDefault(); setActive(active + 1); }
      else if (e.key === "ArrowUp") { e.preventDefault(); setActive(active - 1); }
      else if (e.key === "Enter") {
        if (active >= 0 && current[active]) {
          e.preventDefault();
          window.location.href = rootUrl(current[active].url || "");
        }
      }
    });
    resultsEl.addEventListener("click", (e) => {
      const item = e.target.closest(".search-item");
      if (item) closeSearch();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && !(e.target instanceof HTMLInputElement) && !(e.target instanceof HTMLTextAreaElement) && !dialog.open) {
        e.preventDefault();
        openSearch();
      } else if ((e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        openSearch();
      }
    });
    dialog.addEventListener("click", (e) => {
      if (e.target === dialog) closeSearch();
    });
  }
})();
