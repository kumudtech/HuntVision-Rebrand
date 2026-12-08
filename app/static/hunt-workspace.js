(() => {
  "use strict";

  // Recover the intended app shell if the later workflow sections are parsed
  // as siblings of the main column on this long page.
  const appFrame = document.querySelector(".app-frame");
  const appMain = appFrame?.querySelector(":scope > .app-main");
  const pageShell = appMain?.querySelector(":scope > .page-shell");
  const workflowEscapedShell = appFrame?.querySelector(":scope > .hunt-planning-nav");
  if (appFrame && appMain && pageShell && workflowEscapedShell) {
    const mainIndex = [...appFrame.children].indexOf(appMain);
    const escapedChildren = [...appFrame.children]
      .slice(mainIndex + 1)
      .filter(element => !element.classList.contains("footer"));
    escapedChildren.forEach(element => pageShell.append(element));
    const footer = appFrame.querySelector(":scope > .footer");
    if (footer) appMain.append(footer);
  }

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

  const workflowLinks = [...document.querySelectorAll("[data-hunt-step]")];
  const workflowNav = document.querySelector(".hunt-planning-nav");
  const workflowTargets = workflowLinks.map(link => document.querySelector(link.getAttribute("href"))).filter(Boolean);
  if (workflowLinks.length && workflowTargets.length) {
    const updateWorkflowStep = () => {
      workflowNav?.classList.toggle("is-compact", window.scrollY > 280);
      const activationLine = (workflowNav?.getBoundingClientRect().bottom ?? 146) + 24;
      let current = 0;
      workflowTargets.forEach((target, index) => {
        if (target.getBoundingClientRect().top <= activationLine) current = index;
      });
      workflowLinks.forEach((link, index) => {
        const selected = index === current;
        link.classList.toggle("is-current", selected);
        if (selected) link.setAttribute("aria-current", "step");
        else link.removeAttribute("aria-current");
      });
    };
    let workflowUpdateQueued = false;
    window.addEventListener("scroll", () => {
      if (workflowUpdateQueued) return;
      workflowUpdateQueued = true;
      window.requestAnimationFrame(() => {
        workflowUpdateQueued = false;
        updateWorkflowStep();
      });
    }, { passive: true });
    window.addEventListener("hashchange", updateWorkflowStep);
    window.addEventListener("resize", updateWorkflowStep);
    updateWorkflowStep();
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
  const matrixFilter = document.querySelector("[data-wr-matrix-filter]");
  const matrixItems = [...document.querySelectorAll("[data-wr-technique]")];
  const domainFilterHost = document.querySelector("[data-wr-domain-filters]");
  const enabledDomains = new Set();
  const domainNames = {
    attack_enterprise: "Enterprise ATT&CK",
    attack_ics: "ICS ATT&CK",
    attack_mobile: "Mobile ATT&CK",
    atlas: "MITRE ATLAS",
  };
  if (domainFilterHost) {
    const domains = [...new Map([...document.querySelectorAll("[data-wr-matrix-group][data-wr-domain]")]
      .map(group => [group.dataset.wrDomain, domainNames[group.dataset.wrDomain] || group.querySelector(".hunt-tactic-heading > span")?.textContent.trim() || group.dataset.wrDomain])).entries()];
    domains.forEach(([key, label]) => {
      enabledDomains.add(key);
      const input = document.createElement("input");
      input.type = "checkbox";
      input.checked = true;
      input.value = key;
      input.id = `wr-domain-${key}`;
      input.addEventListener("change", () => {
        input.checked ? enabledDomains.add(key) : enabledDomains.delete(key);
        applyMatrixVisibility();
      });
      const chip = document.createElement("label");
      chip.htmlFor = input.id;
      chip.className = "war-room-domain-chip";
      chip.append(input, document.createTextNode(label));
      domainFilterHost.append(chip);
    });
  }
  function applyMatrixVisibility() {
    const includeAll = Boolean(showAll?.checked);
    const query = (matrixFilter?.value || "").trim().toLocaleLowerCase();
    matrixItems.forEach(item => {
      const inScope = item.dataset.wrInScope === "true";
      const matches = !query || item.textContent.toLocaleLowerCase().includes(query);
      const domainEnabled = !item.dataset.wrDomain || enabledDomains.has(item.dataset.wrDomain);
      item.hidden = (!inScope && !includeAll) || !matches || !domainEnabled;
    });
    document.querySelectorAll("[data-wr-matrix-group]").forEach(group => {
      group.hidden = ![...group.querySelectorAll("[data-wr-technique]")].some(item => !item.hidden);
    });
  }
  showAll?.addEventListener("change", applyMatrixVisibility);
  matrixFilter?.addEventListener("input", applyMatrixVisibility);
  applyMatrixVisibility();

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

  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  document.querySelectorAll(".war-room-data-table").forEach(table => {
    table.querySelectorAll("thead th").forEach((header, columnIndex) => {
      const label = header.textContent.trim();
      if (!label) return;
      header.dataset.wrSortLabel = label;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "war-room-sort-button";
      button.setAttribute("aria-label", `Sort by ${label}`);
      button.append(document.createTextNode(label));
      const marker = document.createElement("span");
      marker.setAttribute("aria-hidden", "true");
      marker.textContent = "↕";
      button.append(marker);
      header.replaceChildren(button);
      button.addEventListener("click", () => {
        const ascending = header.dataset.wrSortDirection !== "ascending";
        table.querySelectorAll("thead th").forEach(item => {
          item.removeAttribute("aria-sort");
          if (item !== header) {
            delete item.dataset.wrSortDirection;
            const itemMarker = item.querySelector(".war-room-sort-button span");
            if (itemMarker) itemMarker.textContent = "↕";
          }
        });
        header.dataset.wrSortDirection = ascending ? "ascending" : "descending";
        header.setAttribute("aria-sort", header.dataset.wrSortDirection);
        marker.textContent = ascending ? "↑" : "↓";
        const body = table.tBodies[0];
        if (!body) return;
        const rows = [...body.rows].filter(row => row.hasAttribute("data-wr-search-row"));
        rows.sort((left, right) => {
          const leftText = left.cells[columnIndex]?.textContent.trim() || "";
          const rightText = right.cells[columnIndex]?.textContent.trim() || "";
          const order = collator.compare(leftText, rightText);
          return ascending ? order : -order;
        });
        rows.forEach(row => body.append(row));
      });
    });
  });

  const detailDialog = document.querySelector("[data-wr-detail-dialog]");
  if (detailDialog) {
    const title = detailDialog.querySelector("[data-wr-detail-title]");
    const intro = detailDialog.querySelector("[data-wr-detail-intro]");
    const fields = detailDialog.querySelector("[data-wr-detail-fields]");
    const description = detailDialog.querySelector("[data-wr-detail-description]");
    const links = detailDialog.querySelector("[data-wr-detail-links]");
    document.querySelectorAll("[data-wr-technique-detail]").forEach(button => {
      button.addEventListener("click", () => {
        title.textContent = `${button.dataset.wrId || "Technique"} · ${button.dataset.wrName || ""}`;
        intro.textContent = `${button.dataset.wrFramework || "Framework reference"} · ${button.dataset.wrDomainLabel || ""} · ${button.dataset.wrTactic || "Tactic not mapped"}`;
        const details = [
          ["Threat profile links", button.dataset.wrProfileLinks],
          ["Platforms", button.dataset.wrPlatforms],
          ["Mapped mitigations", button.dataset.wrMitigations],
          ["Detection strategies", button.dataset.wrDetections],
          ["ATT&CK analytics", button.dataset.wrAnalytics],
          ["Data components", button.dataset.wrComponents],
          ["NIST controls", button.dataset.wrNistControls],
          ["Mapped CVEs", button.dataset.wrKev],
          ["Architecture hypotheses", button.dataset.wrHypotheses],
          ["Analyst priority", button.dataset.wrPriorities],
        ].filter(([, value]) => value);
        fields.replaceChildren();
        details.forEach(([label, value]) => {
          const term = document.createElement("dt");
          term.textContent = label;
          const content = document.createElement("dd");
          content.textContent = value;
          fields.append(term, content);
        });
        const text = button.dataset.wrDescription || "No description is present in this pinned snapshot.";
        description.hidden = false;
        description.querySelector("p").textContent = text;
        links.replaceChildren();
        if (button.dataset.wrUrl) {
          const source = document.createElement("a");
          source.href = button.dataset.wrUrl;
          source.target = "_blank";
          source.rel = "noopener noreferrer";
          source.textContent = "Open framework reference ↗";
          links.append(source);
        }
        (button.dataset.wrHypotheses || "").split(",").map(value => value.trim()).filter(Boolean).forEach(id => {
          const hypothesis = document.createElement("a");
          hypothesis.href = `#hypothesis-${id}`;
          hypothesis.textContent = `Open hypothesis ${id} →`;
          hypothesis.addEventListener("click", () => detailDialog.close());
          links.append(hypothesis);
        });
        if (!detailDialog.open) detailDialog.showModal();
      });
    });
    const cleanCell = cell => {
      const clone = cell.cloneNode(true);
      clone.querySelectorAll("button").forEach(button => button.remove());
      clone.querySelectorAll("select").forEach(select => {
        select.replaceWith(document.createTextNode(select.selectedOptions[0]?.textContent || ""));
      });
      clone.querySelectorAll("details").forEach(detail => {
        const parts = [detail.querySelector("summary")?.textContent || ""];
        detail.querySelectorAll("p").forEach(paragraph => parts.push(paragraph.textContent || ""));
        detail.replaceWith(document.createTextNode(parts.filter(Boolean).join(" — ")));
      });
      return clone.textContent.replace(/\s+/g, " ").trim();
    };
    document.querySelectorAll("tr[data-wr-search-row]").forEach(row => {
      if (!row.cells.length || row.querySelector("[data-wr-row-detail]")) return;
      const primary = row.cells[Math.min(1, row.cells.length - 1)];
      const mainText = cleanCell(primary);
      if (!mainText) return;
      const trigger = document.createElement("button");
      trigger.type = "button";
      trigger.className = "war-room-row-detail";
      trigger.dataset.wrRowDetail = "";
      trigger.textContent = "Details";
      trigger.setAttribute("aria-haspopup", "dialog");
      trigger.setAttribute("aria-label", `Open details for ${mainText.slice(0, 100)}`);
      primary.append(document.createTextNode(" "), trigger);
      trigger.addEventListener("click", () => {
        const table = row.closest("table");
        const headers = [...(table?.tHead?.rows[0]?.cells || [])];
        const titleText = row.querySelector("details summary")?.textContent.trim()
          || primary.querySelector("a, strong")?.textContent.trim()
          || mainText;
        title.textContent = titleText;
        intro.textContent = row.cells[0]?.textContent.trim()
          ? `${row.cells[0].textContent.trim()} · pinned framework reference`
          : "Pinned framework reference";
        fields.replaceChildren();
        [...row.cells].forEach((cell, index) => {
          if (!cell.textContent.trim() || index === Math.min(1, row.cells.length - 1)) return;
          const term = document.createElement("dt");
          term.textContent = headers[index]?.dataset.wrSortLabel || headers[index]?.textContent.trim() || `Field ${index + 1}`;
          const value = document.createElement("dd");
          value.textContent = cleanCell(cell);
          fields.append(term, value);
        });
        const descriptionText = [...row.querySelectorAll("details p")]
          .map(paragraph => paragraph.textContent.trim())
          .filter(Boolean)
          .join("\n\n");
        description.hidden = !descriptionText;
        description.querySelector("p").textContent = descriptionText;
        links.replaceChildren();
        const seen = new Set();
        row.querySelectorAll("a[href^='http']").forEach(link => {
          if (seen.has(link.href)) return;
          seen.add(link.href);
          const anchor = document.createElement("a");
          anchor.href = link.href;
          anchor.target = "_blank";
          anchor.rel = "noopener noreferrer";
          anchor.textContent = link.textContent.trim() || "Open source";
          links.append(anchor);
        });
        if (!detailDialog.open) detailDialog.showModal();
      });
    });
    detailDialog.querySelector("[data-wr-detail-close]")?.addEventListener("click", () => detailDialog.close());
    detailDialog.addEventListener("click", event => {
      if (event.target === detailDialog) detailDialog.close();
    });
  }
})();
