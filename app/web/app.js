/* pedep frontend. Talks to the C++ backend through the WebUI bridge:
 *   await pedep_analyze(path) -> JSON summary or {"error": "..."}
 *   await pedep_node(index)   -> JSON node with outgoing edges
 * Nodes are fetched on demand and cached, so large graphs stay responsive. */

(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const statusEl = $("status");
  const form = $("analyse-form");
  const pathInput = $("path");
  const filterInput = $("filter");
  const tree = $("tree");

  const cache = new Map();   // node index -> node JSON
  let rootIndex = 0;

  /** Waits until WebUI has registered the bound backend functions. */
  async function backendReady(timeoutMs = 10000) {
    const start = Date.now();
    while (typeof window.pedep_analyze !== "function" || typeof window.pedep_node !== "function") {
      if (Date.now() - start > timeoutMs) throw new Error("backend not reachable");
      await new Promise((r) => setTimeout(r, 25));
    }
  }

  function setStatus(text, isError = false) {
    statusEl.textContent = text;
    statusEl.classList.toggle("error", isError);
  }

  async function node(index) {
    if (!cache.has(index)) {
      const data = JSON.parse(await window.pedep_node(index));
      if (data.error) throw new Error(data.error);
      cache.set(index, data);
    }
    return cache.get(index);
  }

  function renderSummary(s) {
    $("s-nodes").textContent = s.nodes;
    $("s-found").textContent = s.found;
    $("s-missing").textContent = s.notFound;
    $("s-apiset").textContent = s.apiSet;
    $("s-arch").textContent = s.archMismatch;
    $("s-errors").textContent = s.loadErrors;
    $("summary").hidden = false;
  }

  /** Builds one tree row. Children are attached when the row is expanded. */
  function rowFor(index, ancestors) {
    const li = document.createElement("li");
    const row = document.createElement("div");
    row.className = "row";
    row.tabIndex = 0;
    row.setAttribute("role", "treeitem");
    row.setAttribute("aria-expanded", "false");
    row.dataset.name = "";

    const caret = document.createElement("span");
    caret.className = "caret";
    caret.textContent = "▸";

    const name = document.createElement("span");
    name.className = "name";

    const badge = document.createElement("span");
    badge.className = "badge";

    row.append(caret, name, badge);
    li.append(row);

    const children = document.createElement("ul");
    children.hidden = true;
    li.append(children);

    const fill = async () => {
      const n = await node(index);
      name.textContent = n.name;
      row.dataset.name = n.name.toLowerCase();
      badge.textContent = { found: "found", not_found: "not found", api_set: "API Set" }[n.kind];
      badge.className = `badge ${n.kind}`;
      for (const flag of [
        n.archMismatch ? `arch ${n.arch}` : null,
        n.loadError ? `load: ${n.loadError}` : null,
      ].filter(Boolean)) {
        const f = document.createElement("span");
        f.className = "flag";
        f.textContent = flag;
        row.append(f);
      }
      if (n.path) row.title = n.path;
    };

    const expand = async () => {
      const open = !children.hidden;
      if (open) {
        children.hidden = true;
        caret.textContent = "▸";
        row.setAttribute("aria-expanded", "false");
        return;
      }
      const n = await node(index);
      if (children.childElementCount === 0) {
        for (const e of n.edges) {
          if (ancestors.includes(e.to)) {
            const cyc = rowFor(e.to, ancestors);
            cyc.querySelector(".row").classList.add("muted");
            cyc.querySelector(".caret").textContent = "↺";
            cyc.dataset.cycle = "true";
            cyc.querySelector(".row").removeAttribute("tabindex");
            children.append(cyc);
            continue;
          }
          children.append(rowFor(e.to, [...ancestors, e.to]));
        }
      }
      children.hidden = false;
      caret.textContent = "▾";
      row.setAttribute("aria-expanded", "true");
    };

    row.addEventListener("click", () => {
      if (li.dataset.cycle) return;
      expand().catch((err) => setStatus(err.message, true));
    });
    row.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        row.click();
      }
    });

    fill().catch((err) => setStatus(err.message, true));
    return li;
  }

  /**
   * Applies the name filter to the rows that are loaded. A matching row keeps
   * its ancestors visible, so its position in the tree stays clear. The filter
   * only sees expanded nodes, because collapsed children are not in the DOM yet.
   */
  function applyFilter() {
    const q = filterInput.value.trim().toLowerCase();
    const items = [...tree.querySelectorAll("li")];
    for (const li of items) li.hidden = false;
    if (q === "") return;

    for (const li of items) {
      li.hidden = !li.firstElementChild.dataset.name.includes(q);
    }
    for (const li of items) {
      if (li.hidden) continue;
      for (let up = li.parentElement.closest("li"); up; up = up.parentElement.closest("li")) {
        up.hidden = false;
      }
    }
  }

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const path = pathInput.value.trim();
    if (!path) return;
    setStatus("Analysing…");
    tree.replaceChildren();
    cache.clear();
    $("tree-section").hidden = true;
    try {
      await backendReady();
      const s = JSON.parse(await window.pedep_analyze(path));
      if (s.error) {
        setStatus(s.error, true);
        $("summary").hidden = true;
        return;
      }
      renderSummary(s);
      rootIndex = 0;
      tree.append(rowFor(rootIndex, [rootIndex]));
      $("tree-section").hidden = false;
      setStatus(`Analysed ${s.root}: ${s.nodes} modules.`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  filterInput.addEventListener("input", applyFilter);
})();
