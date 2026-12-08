(() => {
  "use strict";

  const tabs = [...document.querySelectorAll("[data-wr-tab]")];
  if (!tabs.length) return;
  const panels = [...document.querySelectorAll("[data-wr-panel]")];

  function selectTab(key, updateHash = true) {
    const tab = tabs.find(item => item.dataset.wrTab === key) || tabs.find(item => item.dataset.wrTab === "matrix");
    if (!tab) return;
    tabs.forEach(item => {
      const selected = item === tab;
      item.setAttribute("aria-selected", String(selected));
      item.tabIndex = selected ? 0 : -1;
    });
    panels.forEach(panel => {
      const active = panel.dataset.wrPanel === tab.dataset.wrTab;
      panel.hidden = !active;
    });
    if (updateHash) history.replaceState(null, "", "#wr-panel-" + tab.dataset.wrTab);
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => selectTab(tab.dataset.wrTab));
    tab.addEventListener("keydown", event => {
      let targetIndex = null;
      if (event.key === "ArrowRight") targetIndex = (index + 1) % tabs.length;
      if (event.key === "ArrowLeft") targetIndex = (index - 1 + tabs.length) % tabs.length;
      if (event.key === "Home") targetIndex = 0;
      if (event.key === "End") targetIndex = tabs.length - 1;
      if (targetIndex === null) return;
      event.preventDefault();
      tabs[targetIndex].focus();
      selectTab(tabs[targetIndex].dataset.wrTab);
    });
  });

  const hashMatch = window.location.hash.match(/^#wr-panel-([a-z-]+)$/);
  if (hashMatch && tabs.some(tab => tab.dataset.wrTab === hashMatch[1])) {
    selectTab(hashMatch[1], false);
  } else {
    selectTab(tabs.find(tab => tab.getAttribute("aria-selected") === "true")?.dataset.wrTab, false);
  }

  document.querySelectorAll("[data-wr-filter]").forEach(input => {
    const table = document.getElementById(input.dataset.wrFilter);
    if (!table) return;
    const rows = [...table.querySelectorAll("[data-wr-search-row]")];
    input.addEventListener("input", () => {
      const query = input.value.trim().toLocaleLowerCase();
      rows.forEach(row => {
        row.hidden = query !== "" && !row.textContent.toLocaleLowerCase().includes(query);
      });
    });
  });

  const matrix = document.querySelector("[data-wr-matrix]");
  const modeButtons = [...document.querySelectorAll("[data-wr-mode]")];
  function applyMatrixMode(mode) {
    if (!matrix) return;
    matrix.dataset.wrMode = mode;
    matrix.querySelectorAll("[data-wr-technique]").forEach(cell => {
      const value = mode === "coverage"
        ? Math.max(0, Math.min(4, Number(cell.dataset.wrCoverage || 0))) * 25
        : Math.min(100, 18 + Number(cell.dataset.wrUsage || 0) * 18);
      cell.style.setProperty("--wr-score", value + "%");
    });
    modeButtons.forEach(button => button.setAttribute("aria-pressed", String(button.dataset.wrMode === mode)));
  }
  modeButtons.forEach(button => button.addEventListener("click", () => applyMatrixMode(button.dataset.wrMode)));
  applyMatrixMode(matrix?.dataset.wrMode || "usage");

  const showAll = document.querySelector("[data-wr-show-all]");
  showAll?.addEventListener("change", () => {
    const includeAll = showAll.checked;
    document.querySelectorAll("[data-wr-technique][data-wr-in-scope='false'], #wr-matrix-table tr[data-wr-in-scope='false']").forEach(item => {
      item.hidden = !includeAll;
    });
    document.querySelectorAll("[data-wr-matrix-group]").forEach(group => {
      const hasScoped = Number(group.dataset.wrSelectedCount || 0) > 0;
      group.hidden = !hasScoped && !includeAll;
    });
  });

  const tableToggle = document.querySelector("[data-wr-show-table]");
  const matrixTable = document.getElementById("wr-matrix-table");
  const matrixGrid = document.querySelector("[data-wr-matrix]");
  tableToggle?.addEventListener("click", () => {
    const showTable = matrixTable?.hidden ?? true;
    if (matrixTable) matrixTable.hidden = !showTable;
    if (matrixGrid) matrixGrid.hidden = showTable;
    tableToggle.setAttribute("aria-pressed", String(showTable));
    tableToggle.textContent = showTable ? "Show as matrix" : "Show as table";
  });
})();
