document.documentElement.classList.add("js-ready");

const themeSelect = document.getElementById("theme-select");
if (themeSelect) {
  const availableThemes = new Set(["crimson", "azure"]);
  let savedTheme = "azure";
  try {
    const storedTheme = localStorage.getItem("huntvision-brand-theme");
    if (availableThemes.has(storedTheme)) savedTheme = storedTheme;
    else if (localStorage.getItem("threatvision-theme") === "azure") savedTheme = "azure";
  } catch { /* Keep the default theme when browser storage is unavailable. */ }
  const applyTheme = theme => {
    const selected = availableThemes.has(theme) ? theme : "azure";
    document.documentElement.dataset.theme = selected;
    themeSelect.value = selected;
    try { localStorage.setItem("huntvision-brand-theme", selected); } catch { /* Theme still applies for this page. */ }
  };
  applyTheme(savedTheme);
  themeSelect.addEventListener("change", () => applyTheme(themeSelect.value));
}

const frameworksControl = document.querySelector(".frameworks-control");
if (frameworksControl) {
  const frameworksTrigger = frameworksControl.querySelector("summary");
  document.addEventListener("click", event => {
    if (frameworksControl.open && !frameworksControl.contains(event.target)) {
      frameworksControl.open = false;
    }
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && frameworksControl.open) {
      frameworksControl.open = false;
      frameworksTrigger?.focus();
    }
  });
}

document.querySelectorAll("form[data-confirm-delete]").forEach(form => {
  form.addEventListener("submit", event => {
    if (!window.confirm("Delete this assessment and its saved model?")) event.preventDefault();
  });
});

document.querySelectorAll("form[data-confirm-deactivate]").forEach(form => {
  form.addEventListener("submit", event => {
    if (!window.confirm("Disable this login and revoke its active sessions?")) event.preventDefault();
  });
});

document.querySelectorAll("form[data-confirm-admin-delete]").forEach(form => {
  form.addEventListener("submit", event => {
    if (!window.confirm("Delete this platform administrator account and revoke all of its sessions? This cannot be undone.")) {
      event.preventDefault();
    }
  });
});

document.querySelectorAll("form[data-confirm-default-change]").forEach(form => {
  form.addEventListener("submit", event => {
    if (!window.confirm("Make this the protected default platform administrator? The current default will lose that protection.")) {
      event.preventDefault();
    }
  });
});

document.querySelectorAll("form[data-confirm-account-delete]").forEach(form => {
  form.addEventListener("submit", event => {
    if (!window.confirm("Delete this account and revoke its active sessions? Customer assessment history will be retained. This cannot be undone.")) {
      event.preventDefault();
    }
  });
});

const catalogSyncForm = document.getElementById("catalog-sync-form");
const catalogCards = [...document.querySelectorAll(".catalog-update-card")];
if (catalogSyncForm && catalogCards.length) {
  catalogSyncForm.hidden = false;
  const catalogInputs = catalogCards.map(card => card.querySelector("[data-catalog-select]"));
  const selectAll = document.getElementById("catalog-select-all");
  const selectionLabel = document.getElementById("catalog-sync-selection");
  const progress = document.getElementById("catalog-sync-progress");
  const updateSelection = () => {
    const selected = catalogInputs.filter(input => input.checked).length;
    if (selectionLabel) selectionLabel.textContent = `${selected} source${selected === 1 ? "" : "s"} selected`;
    if (selectAll) {
      selectAll.checked = selected === catalogInputs.length;
      selectAll.indeterminate = selected > 0 && selected < catalogInputs.length;
    }
  };
  const setBusy = busy => {
    catalogInputs.forEach(input => { input.disabled = busy; });
    if (selectAll) selectAll.disabled = busy;
    catalogSyncForm.querySelectorAll("button").forEach(button => { button.disabled = busy; });
    document.querySelectorAll("form[data-source-sync] button").forEach(button => { button.disabled = busy; });
    document.querySelectorAll("form[data-source-sync] select").forEach(select => { select.disabled = busy; });
  };
  selectAll?.addEventListener("change", () => {
    catalogInputs.forEach(input => { input.checked = selectAll.checked; });
    updateSelection();
  });
  catalogInputs.forEach(input => input.addEventListener("change", updateSelection));
  updateSelection();

  const syncCards = async (selectedCards, updateAll = false) => {
    if (!selectedCards.length) {
      if (progress) progress.textContent = "Select at least one source to pull.";
      return;
    }
    const selections = selectedCards.map(card => {
      const name = card.querySelector(".catalog-update-title h3")?.textContent || "catalog";
      const version = card.querySelector('form[data-source-sync] select[name="version"]')?.selectedOptions[0]?.textContent || "Latest available";
      return `${name} · ${version}`;
    });
    const scope = updateAll ? `all ${selectedCards.length} sources` : selectedCards.length === 1 ? "this source" : `${selectedCards.length} selected sources`;
    if (!window.confirm(`Pull the selected release(s) for ${scope} into shared reference data? This changes the active source for all customer workspaces. Completed assessments keep their pinned snapshots.\n\n${selections.join("\n")}`)) return;

    setBusy(true);
    let updated = 0;
    let failed = 0;
    for (const [index, card] of selectedCards.entries()) {
      const label = card.querySelector(".catalog-update-title h3")?.textContent || "Catalog";
      const state = card.querySelector(".catalog-sync-state");
      const form = card.querySelector("form[data-source-sync]");
      card.dataset.syncState = "updating";
      if (state) state.textContent = "Pulling…";
      if (progress) progress.textContent = `Pulling ${label} (${index + 1} of ${selectedCards.length})…`;
      try {
        if (!form) throw new Error("Missing source form");
        const response = await fetch(card.dataset.syncEndpoint, {
          method: "POST",
          body: new FormData(form),
          credentials: "same-origin",
          redirect: "follow",
        });
        const finalUrl = new URL(response.url, window.location.href);
        if (finalUrl.pathname === "/login") {
          window.location.assign(finalUrl.href);
          return;
        }
        if (!response.ok || finalUrl.searchParams.has("error")) throw new Error("The source could not be updated.");
        updated += 1;
        card.dataset.syncState = "updated";
        if (state) state.textContent = "Pulled";
      } catch {
        failed += 1;
        card.dataset.syncState = "failed";
        if (state) state.textContent = "Retry needed";
      }
    }
    if (progress) progress.textContent = failed
      ? `${updated} pulled · ${failed} need a retry. Refreshing catalog details…`
      : `${updated} source${updated === 1 ? "" : "s"} pulled. Refreshing stored data…`;
    window.setTimeout(() => {
      window.location.assign(`/workspace/sections/data?notice=${failed ? "bulk-sync-partial" : "bulk-sync-complete"}#catalog-updates`);
    }, 900);
  };

  catalogSyncForm.addEventListener("submit", event => {
    event.preventDefault();
    const updateAll = event.submitter?.value === "all";
    if (updateAll) {
      catalogInputs.forEach(input => { input.checked = true; });
      updateSelection();
    }
    const selectedCards = catalogCards.filter(card => card.querySelector("[data-catalog-select]")?.checked);
    syncCards(selectedCards, updateAll);
  });
  document.querySelectorAll("form[data-source-sync]").forEach(form => {
    form.addEventListener("submit", event => {
      event.preventDefault();
      const card = form.closest(".catalog-update-card");
      if (card) syncCards([card]);
    });
  });
}

const uploadForm = document.querySelector(".upload-form");
const diagramFile = document.getElementById("diagram-file");
const diagramSelection = document.getElementById("diagram-selection");
const extractButton = document.getElementById("extract-button");

if (uploadForm && diagramFile && diagramSelection && extractButton) {
  const maxBytes = 15 * 1024 * 1024;
  const formatBytes = bytes => bytes < 1024 * 1024
    ? `${Math.max(1, Math.round(bytes / 1024))} KB`
    : `${(bytes / (1024 * 1024)).toFixed(1)} MB`;

  diagramFile.addEventListener("change", () => {
    const file = diagramFile.files?.[0];
    if (!file) {
      diagramSelection.textContent = "No file selected.";
      diagramSelection.classList.remove("upload-selection-error");
      return;
    }
    if (file.size > maxBytes) {
      diagramSelection.textContent = `Selected ${file.name} (${formatBytes(file.size)}). Too large: maximum upload size is 15 MB; it has not been uploaded.`;
      diagramSelection.classList.add("upload-selection-error");
      return;
    }
    diagramSelection.textContent = `Selected ${file.name} (${formatBytes(file.size)}). Ready to upload; not uploaded yet.`;
    diagramSelection.classList.remove("upload-selection-error");
  });

  uploadForm.addEventListener("submit", event => {
    const file = diagramFile.files?.[0];
    if (!file) return;
    if (file.size > maxBytes) {
      event.preventDefault();
      diagramSelection.classList.add("upload-selection-error");
      return;
    }
    diagramSelection.textContent = `Uploading ${file.name} (${formatBytes(file.size)}) and extracting the diagram…`;
    diagramSelection.classList.remove("upload-selection-error");
    extractButton.disabled = true;
    extractButton.textContent = "Uploading…";
  });
}

document.querySelectorAll(".threat-profile-form").forEach(form => {
  const sourceButtons = [...form.querySelectorAll("[data-profile-source-button]")];
  const sourcePanels = [...form.querySelectorAll("[data-profile-domain-panel]")];
  const selections = [...form.querySelectorAll("[data-profile-selection]")];
  const sourceTotal = form.querySelector("[data-profile-selection-total]");
  const breakdown = form.querySelector("[data-profile-selection-breakdown]");
  const chips = form.querySelector("[data-profile-selection-chips]");
  const clearAll = form.querySelector("[data-profile-clear-all]");
  const categoryTabs = [];
  const livePreview = document.querySelector("[data-profile-preview]");
  let previewTimer = 0;
  let previewRequest = null;

  const appendText = (host, tag, className, value) => {
    const element = document.createElement(tag);
    if (className) element.className = className;
    element.textContent = value;
    host.append(element);
    return element;
  };

  const renderProfilePreview = data => {
    if (!livePreview) return;
    const empty = livePreview.querySelector("[data-preview-empty]");
    const content = livePreview.querySelector("[data-preview-content]");
    const status = livePreview.querySelector("[data-preview-status]");
    if (!data.has_scope) {
      empty.hidden = false;
      content.hidden = true;
      status.textContent = "Waiting for selections";
      return;
    }
    empty.hidden = true;
    content.hidden = false;
    status.textContent = `Draft · ${data.selected_count} selected ${data.selected_count === 1 ? "reference" : "references"}`;

    const selectedHost = livePreview.querySelector("[data-preview-selection]");
    selectedHost.replaceChildren();
    for (const item of data.selected_entries || []) {
      const chip = document.createElement("span");
      chip.className = `hunt-preview-chip${item.domain === "ATLAS" ? " is-atlas" : ""}`;
      appendText(chip, "small", "", `${item.domain} · ${item.kind} · ${item.id}`);
      appendText(chip, "strong", "", item.name);
      selectedHost.append(chip);
    }
    if (data.omitted_selected_entries) {
      appendText(selectedHost, "span", "hunt-preview-more", `+${data.omitted_selected_entries} more selected`);
    }

    const countCards = [
      ["Techniques", data.counts.techniques],
      ["Tactics", data.counts.tactics],
      ["Mitigations", data.counts.mitigations],
      ["Detection references", data.counts.detections],
      ["Telemetry components", data.counts.data_components],
      ["NIST controls", data.counts.nist_controls],
      ["Mapped CVEs", data.counts.kev_cves],
    ];
    const kpis = livePreview.querySelector("[data-preview-kpis]");
    kpis.replaceChildren();
    for (const [label, value] of countCards) {
      const card = document.createElement("div");
      appendText(card, "span", "", label);
      appendText(card, "strong", "", Number(value || 0).toLocaleString());
      kpis.append(card);
    }

    const tactics = data.tactics_preview || [];
    const tacticHost = livePreview.querySelector("[data-preview-tactics]");
    tacticHost.replaceChildren();
    livePreview.querySelector("[data-preview-tactic-total]").textContent = `${data.counts.tactics} tactic groups`;
    const maxTacticCount = Math.max(1, ...tactics.map(item => item.techniques || 0));
    for (const tactic of tactics) {
      const row = document.createElement("div");
      row.className = "hunt-preview-tactic";
      const label = document.createElement("div");
      appendText(label, "strong", "", tactic.name);
      appendText(label, "small", "", tactic.domain);
      const bar = document.createElement("span");
      bar.className = "hunt-preview-tactic-bar";
      const fill = document.createElement("i");
      fill.style.width = `${Math.max(3, (tactic.techniques / maxTacticCount) * 100)}%`;
      bar.append(fill);
      appendText(row, "b", "", Number(tactic.techniques || 0).toLocaleString());
      row.append(label, bar);
      tacticHost.append(row);
    }

    const techniqueRows = data.techniques_preview || [];
    const techniqueHost = livePreview.querySelector("[data-preview-techniques]");
    techniqueHost.replaceChildren();
    livePreview.querySelector("[data-preview-technique-total]").textContent = `${data.counts.techniques} total`;
    for (const technique of techniqueRows) {
      const row = document.createElement("div");
      row.className = "hunt-preview-technique";
      appendText(row, "code", "", technique.id);
      const details = document.createElement("span");
      appendText(details, "strong", "", technique.name);
      appendText(details, "small", "", `${technique.domain}${technique.tactics.length ? ` · ${technique.tactics.join(", ")}` : ""}`);
      row.append(details);
      techniqueHost.append(row);
    }
    if (!techniqueRows.length) appendText(techniqueHost, "p", "hunt-preview-more", "No linked techniques are present in the selected catalog snapshot.");
    const remainingTechniques = Math.max(0, data.counts.techniques - techniqueRows.length);
    if (remainingTechniques) appendText(techniqueHost, "p", "hunt-preview-more", `Showing ${techniqueRows.length} of ${Number(data.counts.techniques).toLocaleString()} candidate techniques · open the matrix below for the full list.`);
  };

  const updateProfilePreview = () => {
    if (!livePreview) return;
    window.clearTimeout(previewTimer);
    previewRequest?.abort();
    const status = livePreview.querySelector("[data-preview-status]");
    status.textContent = "Updating scope…";
    previewTimer = window.setTimeout(async () => {
      const controller = new AbortController();
      previewRequest = controller;
      try {
        const response = await fetch(livePreview.dataset.previewUrl, {
          method: "POST",
          body: new FormData(form),
          credentials: "same-origin",
          headers: {"Accept": "application/json"},
          signal: controller.signal,
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "The live profile preview could not be updated.");
        renderProfilePreview(data);
      } catch (error) {
        if (error.name !== "AbortError") status.textContent = error.message || "Preview unavailable";
      }
    }, 260);
  };

  const selectedFor = source => selections.filter(input => input.checked && input.dataset.profileSource === source);
  const renderSelection = () => {
    const selected = selections.filter(input => input.checked);
    const counts = new Map(sourceButtons.map(button => [button.dataset.profileSourceButton, selectedFor(button.dataset.profileSourceButton).length]));
    for (const button of sourceButtons) {
      const source = button.dataset.profileSourceButton;
      const count = counts.get(source) || 0;
      const badge = button.querySelector("[data-profile-source-count]");
      if (badge) badge.textContent = String(count);
    }
    for (const item of categoryTabs) {
      const count = item.picker.querySelectorAll("[data-profile-selection]:checked").length;
      item.count.textContent = String(count);
    }
    if (sourceTotal) sourceTotal.textContent = `${selected.length} selected`;
    if (breakdown) {
      const attackCount = selected.filter(input => input.dataset.profileSource?.startsWith("attack_")).length;
      const atlasCount = counts.get("atlas") || 0;
      breakdown.textContent = selected.length
        ? `${selected.length} selected · ${attackCount} ATT&CK references · ${atlasCount} ATLAS references`
        : "No threat references selected yet.";
    }
    if (clearAll) clearAll.hidden = selected.length === 0;
    if (!chips) return;
    chips.replaceChildren();
    for (const input of selected.slice(0, 8)) {
      const chip = document.createElement("span");
      chip.className = `profile-selection-chip${input.dataset.profileSource === "atlas" ? " is-atlas" : ""}`;
      const label = document.createElement("span");
      label.textContent = `${input.value} · ${input.getAttribute("aria-label") || input.value}`;
      const remove = document.createElement("button");
      remove.type = "button";
      remove.textContent = "×";
      remove.setAttribute("aria-label", `Remove ${input.getAttribute("aria-label") || input.value}`);
      remove.addEventListener("click", () => {
        input.checked = false;
        input.dispatchEvent(new Event("change", { bubbles: true }));
      });
      chip.append(label, remove);
      chips.append(chip);
    }
    if (selected.length > 8) {
      const more = document.createElement("span");
      more.className = "profile-selection-more";
      more.textContent = `+${selected.length - 8} more`;
      chips.append(more);
    }
  };

  const setSource = source => {
    for (const button of sourceButtons) {
      const active = button.dataset.profileSourceButton === source;
      button.setAttribute("aria-pressed", String(active));
    }
    for (const panel of sourcePanels) {
      const active = panel.dataset.profileDomainPanel === source;
      panel.hidden = !active;
      if (active) {
        const pickers = [...panel.querySelectorAll(".profile-picker:not(.profile-platform-picker)")];
        if (pickers.length && !pickers.some(picker => picker.open)) pickers[0].open = true;
      }
    }
  };

  for (const panel of sourcePanels) {
    const pickers = [...panel.querySelectorAll(".profile-picker:not(.profile-platform-picker)")];
    if (pickers.length < 2) continue;
    const tabs = document.createElement("div");
    tabs.className = "profile-category-tabs";
    tabs.setAttribute("role", "group");
    tabs.setAttribute("aria-label", "Threat profile category");
    const buttons = pickers.map((picker, index) => {
      const label = picker.querySelector("summary > span:first-child")?.textContent.trim() || "Category " + (index + 1);
      const id = "profile-category-" + panel.dataset.profileDomainPanel + "-" + index;
      picker.id = id;
      picker.hidden = true;
      picker.open = false;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "profile-category-tab";
      button.id = id + "-tab";
      button.setAttribute("aria-pressed", "false");
      button.setAttribute("aria-controls", id);
      picker.setAttribute("aria-labelledby", button.id);
      const title = document.createElement("span");
      title.textContent = label;
      const count = document.createElement("b");
      count.textContent = String(picker.querySelectorAll("[data-profile-selection]:checked").length);
      button.append(title, count);
      button.addEventListener("click", () => {
        for (const item of categoryTabs.filter(candidate => candidate.panel === panel)) {
          const active = item.picker === picker;
          item.picker.hidden = !active;
          item.picker.open = active;
          item.button.setAttribute("aria-pressed", String(active));
        }
      });
      picker.classList.add("profile-category-panel");
      categoryTabs.push({panel, picker, button, count});
      return button;
    });
    tabs.append(...buttons);
    pickers[0].parentElement.insertBefore(tabs, pickers[0]);
    const initial = pickers.find(picker => picker.querySelector("[data-profile-selection]:checked")) || pickers[0];
    for (const item of categoryTabs.filter(candidate => candidate.panel === panel)) {
      const active = item.picker === initial;
      item.picker.hidden = !active;
      item.picker.open = active;
      item.button.setAttribute("aria-pressed", String(active));
    }
  }

  for (const button of sourceButtons) {
    button.addEventListener("click", () => setSource(button.dataset.profileSourceButton));
  }

  for (const input of selections) input.addEventListener("change", () => {
    const picker = input.closest(".profile-picker");
    const limit = Number(picker?.dataset.profileLimit || 0);
    const selectedInCategory = selections.filter(candidate => candidate.name === input.name && candidate.checked).length;
    const limitMessage = picker?.querySelector("[data-profile-limit-message]");
    if (input.checked && limit && selectedInCategory > limit) {
      input.checked = false;
      if (limitMessage) {
        limitMessage.textContent = "Limit " + limit + " per category. Refine search before adding more.";
        limitMessage.hidden = false;
      }
    } else if (limitMessage && !input.checked) {
      limitMessage.textContent = "";
      limitMessage.hidden = true;
    }
    renderSelection();
  });
  form.addEventListener("change", event => {
    if (event.target.matches("input[type=checkbox], select")) updateProfilePreview();
  });
  clearAll?.addEventListener("click", () => {
    for (const input of selections) {
      if (input.checked) {
        input.checked = false;
        input.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }
  });

  for (const picker of form.querySelectorAll(".profile-picker")) {
    const search = picker.querySelector("[data-profile-search]");
    const descriptions = picker.querySelector("[data-profile-description-toggle]");
    const options = [...picker.querySelectorAll("[data-profile-option]")];
    const resultsCount = picker.querySelector("[data-profile-results-count]");
    const limitMessage = picker.querySelector("[data-profile-limit-message]");
    const filterKeys = (picker.dataset.profileFilters || "").split(",").map(value => value.trim()).filter(Boolean);
    let filterHost = picker.querySelector("[data-profile-filter-controls]");
    if (filterKeys.length && !filterHost) {
      filterHost = document.createElement("div");
      filterHost.className = "profile-filter-controls";
      filterHost.dataset.profileFilterControls = "";
      const searchLabel = search?.closest("label");
      if (searchLabel) searchLabel.insertAdjacentElement("afterend", filterHost);
      else picker.insertBefore(filterHost, picker.querySelector("[data-profile-description-toggle]")?.closest("label") || picker.firstChild);
    }
    const pickerTitle = picker.querySelector("summary > span:first-child")?.textContent.trim().toLocaleLowerCase() || "";
    const typeTitle = pickerTitle.includes("software") ? "Software type"
      : pickerTitle.includes("case stud") ? "Case study type"
        : pickerTitle.includes("entit") ? "Entity type" : "Type";
    const filterTitles = {
      type: typeTitle, platform: "Platform", category: "Software category", purpose: "Activity purpose",
    };
    const filters = [];
    for (const key of filterKeys) {
      const labelText = key === "since"
        ? (picker.dataset.profileFilters.includes("purpose") ? "Dated since" : "Active since")
        : filterTitles[key] || key;
      const label = document.createElement("label");
      label.className = "profile-filter-label";
      const caption = document.createElement("span");
      caption.textContent = labelText;
      const select = document.createElement("select");
      select.dataset.profileFilter = key;
      const any = document.createElement("option");
      any.value = "";
      any.textContent = key === "since" ? "Any time" : `Any ${labelText.toLocaleLowerCase()}`;
      select.append(any);
      if (key === "since") {
        const year = new Date().getFullYear();
        [1, 2, 3, 5, 10].forEach(offset => {
          const option = document.createElement("option");
          option.value = String(year - offset);
          option.textContent = `${labelText} ${year - offset}`;
          select.append(option);
        });
      } else {
        const attr = `filter${key[0].toUpperCase()}${key.slice(1)}`;
        const values = [...new Set(options.flatMap(option => (option.dataset[attr] || "").split("|").map(value => value.trim()).filter(Boolean)))];
        values.sort((left, right) => left.localeCompare(right, undefined, {sensitivity:"base", numeric:true}));
        values.forEach(value => {
          const option = document.createElement("option");
          option.value = value;
          option.textContent = value.replaceAll("-", " ").replace(/\bai\b/gi, "AI");
          select.append(option);
        });
      }
      label.append(caption, select);
      filterHost?.append(label);
      filters.push({key, select});
      select.addEventListener("change", () => updateVisibleOptions());
    }
    if (filterHost) filterHost.hidden = filters.length === 0;
    const updateVisibleOptions = () => {
      const terms = (search?.value || "").trim().toLocaleLowerCase().split(/\s+/).filter(Boolean);
      const includeDescriptions = Boolean(descriptions?.checked);
      let visible = 0;
      for (const option of options) {
        const haystack = `${option.dataset.search || ""} ${includeDescriptions ? option.dataset.description || "" : ""}`.toLocaleLowerCase();
        const matchesFilters = filters.every(({key, select}) => {
          if (!select.value) return true;
          if (key === "since") return Number((option.dataset.lastActive || option.dataset.startDate || "").slice(0, 4)) >= Number(select.value);
          const attr = `filter${key[0].toUpperCase()}${key.slice(1)}`;
          return (option.dataset[attr] || "").split("|").some(value => value.trim().toLocaleLowerCase() === select.value.toLocaleLowerCase());
        });
        const matches = terms.every(term => haystack.includes(term)) && matchesFilters;
        option.hidden = !matches;
        if (matches) visible += 1;
      }
      if (resultsCount) resultsCount.textContent = `${visible} shown`;
    };
    search?.addEventListener("input", updateVisibleOptions);
    descriptions?.addEventListener("change", updateVisibleOptions);
    updateVisibleOptions();
    picker.querySelector("[data-profile-select-visible]")?.addEventListener("click", () => {
      const limit = Number(picker.dataset.profileLimit || 0);
      const selectionName = options.map(option => option.querySelector("[data-profile-selection]")?.name).find(Boolean);
      let selectedInCategory = selections.filter(input => input.name === selectionName && input.checked).length;
      let skipped = 0;
      for (const option of options) {
        const input = option.querySelector("[data-profile-selection]");
        if (input && !option.hidden && !input.checked) {
          if (limit && selectedInCategory >= limit) {
            skipped += 1;
            continue;
          }
          input.checked = true;
          selectedInCategory += 1;
          input.dispatchEvent(new Event("change", { bubbles: true }));
        }
      }
      if (limitMessage) {
        limitMessage.textContent = skipped ? "Limit " + limit + " per category. Refine search to select the rest." : "";
        limitMessage.hidden = !skipped;
      }
    });
    picker.querySelector("[data-profile-clear-visible]")?.addEventListener("click", () => {
      for (const option of options) {
        const input = option.querySelector("[data-profile-selection]");
        if (input && !option.hidden && input.checked) {
          input.checked = false;
          input.dispatchEvent(new Event("change", { bubbles: true }));
        }
      }
      if (limitMessage) {
        limitMessage.textContent = "";
        limitMessage.hidden = true;
      }
    });
  }

  const initialSource = sourceButtons
    .map((button, index) => ({ source: button.dataset.profileSourceButton, index, count: selectedFor(button.dataset.profileSourceButton).length }))
    .sort((a, b) => b.count - a.count || a.index - b.index)[0]?.source;
  if (initialSource) setSource(initialSource);
  renderSelection();
  updateProfilePreview();
});

const accountDialogOpeners = new WeakMap();
document.querySelectorAll("[data-dialog-open]").forEach(opener => {
  opener.addEventListener("click", () => {
    const dialog = document.getElementById(opener.dataset.dialogOpen);
    if (!(dialog instanceof HTMLDialogElement) || dialog.open) return;
    accountDialogOpeners.set(dialog, opener);
    dialog.showModal();
    dialog.querySelector("input:not([type=hidden]),select")?.focus({ preventScroll: true });
  });
});

document.querySelectorAll(".account-dialog").forEach(dialog => {
  dialog.querySelectorAll("[data-dialog-close]").forEach(button => {
    button.addEventListener("click", () => dialog.close());
  });
  dialog.addEventListener("click", event => {
    if (event.target === dialog) dialog.close();
  });
  dialog.addEventListener("close", () => {
    dialog.querySelectorAll('input[type="password"]').forEach(input => {
      input.value = "";
      input.type = "password";
      input.setCustomValidity("");
      const toggle = input.closest(".password-input-wrap")?.querySelector(".password-visibility-toggle");
      if (toggle) {
        toggle.textContent = "Show";
        toggle.setAttribute("aria-label", "Show password");
      }
    });
    dialog.querySelectorAll("[data-strength-label]").forEach(label => { label.textContent = "Use at least 14 characters."; });
    dialog.querySelectorAll(".password-strength").forEach(meter => { meter.dataset.score = "0"; });
    dialog.querySelectorAll("[data-password-match-message]").forEach(message => { message.textContent = ""; });
    const opener = accountDialogOpeners.get(dialog);
    if (opener?.isConnected) opener.focus({ preventScroll: true });
    accountDialogOpeners.delete(dialog);
  });
});

document.querySelectorAll("form[data-password-match]").forEach(form => {
  const password = form.querySelector('input[name="password"]');
  const confirmation = form.querySelector('input[name="password_confirm"]');
  const message = form.querySelector("[data-password-match-message]");
  if (!password || !confirmation) return;
  const updateMatch = () => {
    const mismatch = confirmation.value.length > 0 && password.value !== confirmation.value;
    confirmation.setCustomValidity(mismatch ? "Passwords do not match." : "");
    if (message) {
      message.textContent = mismatch ? "Passwords do not match." : (confirmation.value ? "✓ Passwords match." : "");
      message.dataset.state = mismatch ? "error" : "success";
    }
  };
  password.addEventListener("input", updateMatch);
  confirmation.addEventListener("input", updateMatch);
  form.addEventListener("submit", event => {
    updateMatch();
    if (!confirmation.checkValidity()) {
      event.preventDefault();
      confirmation.reportValidity();
    }
  });
});

document.querySelectorAll("input[data-password-strength]").forEach(input => {
  const field = input.closest(".field");
  const meter = field?.querySelector(".password-strength");
  const label = field?.querySelector("[data-strength-label]");
  if (!meter || !label) return;
  input.addEventListener("input", () => {
    const value = input.value;
    let score = value.length >= 14 ? 1 : 0;
    if (value.length >= 18) score += 1;
    const variety = [/[a-z]/.test(value), /[A-Z]/.test(value), /\d/.test(value), /[^a-zA-Z0-9]/.test(value)].filter(Boolean).length;
    if (variety >= 3) score += 1;
    if (value.length >= 24 && variety >= 4) score += 1;
    meter.dataset.score = String(score);
    label.textContent = value.length === 0
      ? "Use at least 14 characters."
      : `${["Weak", "Weak", "Fair", "Strong", "Very strong"][score]}${value.length < 14 ? " · use at least 14 characters" : ""}`;
  });
});

document.querySelectorAll(".account-management-page input[type=\"password\"],.customer-workspaces-page input[type=\"password\"]").forEach(input => {
  if (input.closest(".password-input-wrap")) return;
  const wrap = document.createElement("span");
  wrap.className = "password-input-wrap";
  input.before(wrap);
  wrap.append(input);
  const toggle = document.createElement("button");
  toggle.className = "password-visibility-toggle";
  toggle.type = "button";
  toggle.textContent = "Show";
  toggle.setAttribute("aria-label", "Show password");
  toggle.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.textContent = show ? "Hide" : "Show";
    toggle.setAttribute("aria-label", `${show ? "Hide" : "Show"} password`);
    input.focus({ preventScroll: true });
  });
  wrap.append(toggle);
});

document.querySelectorAll("[data-copy-text]").forEach(button => {
  button.addEventListener("click", async () => {
    const value = button.dataset.copyText || "";
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      button.textContent = "Copied";
      button.dataset.copyState = "copied";
      window.setTimeout(() => {
        button.textContent = "Copy";
        delete button.dataset.copyState;
      }, 1500);
    } catch {
      const code = button.parentElement?.querySelector("code");
      if (code) {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection?.removeAllRanges();
        selection?.addRange(range);
        button.textContent = "ID selected";
      } else {
        button.textContent = "Copy failed";
      }
      window.setTimeout(() => { button.textContent = "Copy"; }, 1800);
    }
  });
});

const glossary = document.querySelector(".library-glossary");
if (glossary) {
  const search = glossary.querySelector("[data-glossary-search]");
  const status = glossary.querySelector("[data-glossary-status]");
  const empty = glossary.querySelector("[data-glossary-empty]");
  const entries = [...glossary.querySelectorAll("[data-glossary-entry]")];
  const categories = [...glossary.querySelectorAll("[data-glossary-category]")];
  const columnLabels = [...(glossary.querySelector("thead tr")?.cells || [])].map(cell => cell.textContent.trim());
  entries.forEach(row => [...row.cells].forEach((cell, index) => {
    if (cell.tagName === "TD") cell.dataset.label = columnLabels[index] || "Definition";
  }));
  const updateGlossary = () => {
    const query = search?.value.trim().toLocaleLowerCase() || "";
    let visible = 0;
    entries.forEach(row => {
      row.hidden = query !== "" && !row.textContent.toLocaleLowerCase().includes(query);
      if (!row.hidden) visible += 1;
    });
    categories.forEach(category => {
      let row = category.nextElementSibling;
      let hasVisibleEntry = false;
      while (row && !row.hasAttribute("data-glossary-category")) {
        if (row.hasAttribute("data-glossary-entry") && !row.hidden) hasVisibleEntry = true;
        row = row.nextElementSibling;
      }
      category.hidden = !hasVisibleEntry;
    });
    if (status) {
      status.textContent = query
        ? `${visible} of ${entries.length} terms match “${search.value.trim()}”.`
        : `All ${entries.length} glossary terms are shown.`;
    }
    if (empty) empty.hidden = visible > 0;
  };
  search?.addEventListener("input", updateGlossary);
  updateGlossary();
}

const createWorkspaceForm = document.querySelector("[data-customer-workspace-form]");
if (createWorkspaceForm) {
  const nameInput = createWorkspaceForm.querySelector("[data-customer-name-input]");
  const idInput = createWorkspaceForm.querySelector("[data-customer-id-input]");
  if (nameInput && idInput) {
    nameInput.addEventListener("input", () => {
      if (idInput.dataset.edited === "true") return;
      idInput.value = nameInput.value
        .normalize("NFKD")
        .replace(/[\u0300-\u036f]/g, "")
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "")
        .slice(0, 63)
        .replace(/-+$/g, "");
    });
    idInput.addEventListener("input", () => { idInput.dataset.edited = "true"; });
  }
}

document.querySelectorAll("[data-created-at]").forEach(dateElement => {
  const timestamp = Number(dateElement.dataset.createdAt);
  if (!Number.isFinite(timestamp) || timestamp <= 0) return;
  const date = new Date(timestamp * 1000);
  if (Number.isNaN(date.getTime())) return;
  dateElement.dateTime = date.toISOString();
  dateElement.textContent = new Intl.DateTimeFormat(undefined, { year: "numeric", month: "short", day: "numeric" }).format(date);
});

document.querySelectorAll("[data-customer-directory]").forEach(directory => {
  const search = directory.querySelector("[data-customer-search]");
  const sort = directory.querySelector("[data-customer-sort]");
  const list = directory.querySelector("[data-customer-cards]");
  const resultCount = directory.querySelector("[data-customer-result-count]");
  const emptyState = directory.querySelector("[data-customer-no-results]");
  if (!search || !sort || !list || !resultCount) return;
  const cards = [...list.querySelectorAll(".admin-customer-card")];
  const refreshDirectory = () => {
    const query = search.value.trim().toLocaleLowerCase();
    const compareName = (left, right) => (left.dataset.customerName || "").localeCompare(right.dataset.customerName || "", undefined, { sensitivity: "base", numeric: true });
    const compareId = (left, right) => (left.dataset.customerId || "").localeCompare(right.dataset.customerId || "", undefined, { sensitivity: "base", numeric: true });
    const sorters = {
      "name-asc": compareName,
      "name-desc": (left, right) => compareName(right, left),
      "users-desc": (left, right) => Number(right.dataset.customerUsers) - Number(left.dataset.customerUsers) || compareName(left, right),
      "users-asc": (left, right) => Number(left.dataset.customerUsers) - Number(right.dataset.customerUsers) || compareName(left, right),
      "id-asc": compareId,
    };
    cards.sort(sorters[sort.value] || compareName);
    cards.forEach(card => {
      const terms = `${card.dataset.customerName || ""} ${card.dataset.customerId || ""} ${card.textContent || ""}`.toLocaleLowerCase();
      card.hidden = query !== "" && !terms.includes(query);
      list.append(card);
    });
    const visibleCount = cards.filter(card => !card.hidden).length;
    resultCount.textContent = `${visibleCount} ${visibleCount === 1 ? "workspace" : "workspaces"}`;
    if (emptyState) emptyState.hidden = visibleCount > 0;
  };
  search.addEventListener("input", refreshDirectory);
  sort.addEventListener("change", refreshDirectory);
  refreshDirectory();
});

const sidebarToggle = document.querySelector("[data-sidebar-toggle]");
const sidebarOverlay = document.querySelector("[data-sidebar-close]");
const appSidebar = document.getElementById("app-sidebar");
if (sidebarToggle && sidebarOverlay && appSidebar) {
  const setSidebarOpen = open => {
    document.body.classList.toggle("sidebar-open", open);
    sidebarToggle.setAttribute("aria-expanded", String(open));
    sidebarToggle.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
    sidebarOverlay.hidden = !open;
  };
  sidebarToggle.addEventListener("click", () => setSidebarOpen(sidebarToggle.getAttribute("aria-expanded") !== "true"));
  sidebarOverlay.addEventListener("click", () => setSidebarOpen(false));
  appSidebar.querySelectorAll("a").forEach(link => link.addEventListener("click", () => setSidebarOpen(false)));
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && sidebarToggle.getAttribute("aria-expanded") === "true") {
      setSidebarOpen(false);
      sidebarToggle.focus();
    }
  });
  window.addEventListener("resize", () => {
    if (window.innerWidth > 1100) setSidebarOpen(false);
  });
}

const desktopSidebarToggle = document.querySelector("[data-sidebar-collapse]");
if (desktopSidebarToggle && appSidebar) {
  const navGroups = [...appSidebar.querySelectorAll(".sidebar-nav-group")];
  let expandedGroupState = null;
  let railGroupsExpanded = false;
  const tooltip = document.createElement("div");
  tooltip.className = "sidebar-nav-tooltip";
  tooltip.id = "sidebar-nav-tooltip";
  tooltip.setAttribute("role", "tooltip");
  tooltip.hidden = true;
  document.body.append(tooltip);
  let tooltipTarget = null;

  appSidebar.querySelectorAll("[title]").forEach(element => {
    element.dataset.sidebarTooltip = element.getAttribute("title") || "";
    if (element.matches(".sidebar-tenant, .sidebar-user")) element.setAttribute("aria-label", element.dataset.sidebarTooltip);
    element.removeAttribute("title");
  });
  appSidebar.querySelectorAll(".sidebar-link, .sidebar-account-link").forEach(link => {
    const copy = link.querySelector(".sidebar-link-copy");
    const label = copy?.textContent.trim();
    if (label) link.setAttribute("aria-label", label);
    if (label && !link.dataset.sidebarTooltip) link.dataset.sidebarTooltip = label;
  });
  navGroups.forEach(group => {
    const labelCopy = group.querySelector(".sidebar-nav-label-copy");
    const label = labelCopy?.textContent.trim();
    const summary = group.querySelector(".sidebar-nav-label");
    if (labelCopy) labelCopy.setAttribute("aria-hidden", "true");
    if (summary && label) summary.setAttribute("aria-label", label);
  });

  const hideTooltip = () => {
    if (tooltipTarget?.getAttribute("aria-describedby") === tooltip.id) tooltipTarget.removeAttribute("aria-describedby");
    tooltipTarget = null;
    tooltip.hidden = true;
  };
  const showTooltip = target => {
    if (!document.body.classList.contains("sidebar-collapsed")) return;
    const label = target.dataset.sidebarTooltip;
    if (!label) return;
    if (tooltipTarget && tooltipTarget !== target) hideTooltip();
    tooltipTarget = target;
    tooltip.textContent = label;
    tooltip.hidden = false;
    const rect = target.getBoundingClientRect();
    const left = Math.min(rect.right + 8, window.innerWidth - tooltip.offsetWidth - 8);
    const top = Math.max(8, Math.min(rect.top + (rect.height - tooltip.offsetHeight) / 2, window.innerHeight - tooltip.offsetHeight - 8));
    tooltip.style.left = `${left}px`;
    tooltip.style.top = `${top}px`;
    if (target.matches("a, button, summary")) target.setAttribute("aria-describedby", tooltip.id);
  };
  const tooltipSelector = ".sidebar-link, .sidebar-account-link, .sidebar-tenant, .sidebar-user, .sidebar-brand";
  appSidebar.addEventListener("pointerover", event => {
    const target = event.target.closest(tooltipSelector);
    if (target && appSidebar.contains(target)) showTooltip(target);
  });
  appSidebar.addEventListener("pointerout", event => {
    const target = event.target.closest(tooltipSelector);
    if (target && !target.contains(event.relatedTarget)) hideTooltip();
  });
  appSidebar.addEventListener("focusin", event => {
    const target = event.target.closest(".sidebar-link, .sidebar-account-link, .sidebar-brand");
    if (target) showTooltip(target);
  });
  appSidebar.addEventListener("focusout", event => {
    const target = event.target.closest(".sidebar-link, .sidebar-account-link, .sidebar-brand");
    if (target && !target.contains(event.relatedTarget)) hideTooltip();
  });
  appSidebar.addEventListener("keydown", event => {
    if (event.key === "Escape") hideTooltip();
  });

  const applyRailGroups = active => {
    if (active && !railGroupsExpanded) {
      expandedGroupState = navGroups.map(group => ({ open: group.open, name: group.getAttribute("name") }));
      navGroups.forEach(group => group.removeAttribute("name"));
      navGroups.forEach(group => { group.open = true; });
      railGroupsExpanded = true;
    } else if (!active && railGroupsExpanded) {
      navGroups.forEach(group => group.removeAttribute("name"));
      navGroups.forEach((group, index) => { group.open = expandedGroupState?.[index]?.open ?? false; });
      navGroups.forEach((group, index) => {
        const name = expandedGroupState?.[index]?.name;
        if (name) group.setAttribute("name", name);
      });
      railGroupsExpanded = false;
    }
  };

  let storedCollapsed = false;
  try { storedCollapsed = localStorage.getItem("huntvision-sidebar-collapsed") === "true"; } catch { /* Use the expanded navigation when storage is unavailable. */ }
  const applyCollapsed = collapsed => {
    const desktop = window.innerWidth > 1100;
    const isCollapsed = Boolean(collapsed && desktop);
    document.body.classList.toggle("sidebar-collapsed", isCollapsed);
    applyRailGroups(isCollapsed);
    if (!isCollapsed) hideTooltip();
    const expanded = !collapsed || !desktop;
    desktopSidebarToggle.setAttribute("aria-expanded", String(expanded));
    desktopSidebarToggle.setAttribute("aria-label", expanded ? "Collapse navigation" : "Expand navigation");
    desktopSidebarToggle.title = expanded ? "Collapse navigation" : "Expand navigation";
  };
  applyCollapsed(storedCollapsed);
  desktopSidebarToggle.addEventListener("click", () => {
    storedCollapsed = !document.body.classList.contains("sidebar-collapsed");
    try { localStorage.setItem("huntvision-sidebar-collapsed", String(storedCollapsed)); } catch { /* Keep the selected state for this page. */ }
    applyCollapsed(storedCollapsed);
  });
  window.addEventListener("resize", () => applyCollapsed(storedCollapsed));
}

document.querySelectorAll("[data-architecture-map]").forEach(map => {
  const nodes = [...map.querySelectorAll(".architecture-map-node")];
  const edges = [...map.querySelectorAll(".architecture-map-edges path")];
  const candidates = [...map.querySelectorAll("[data-map-candidate]")];
  const noRelated = map.querySelector("[data-map-no-related]");
  const detailFields = Object.fromEntries([...map.querySelectorAll("[data-map-detail]")].map(element => [element.dataset.mapDetail, element]));
  const chooseNode = node => {
    const componentId = node.dataset.componentId || "";
    nodes.forEach(item => {
      const selected = item === node;
      item.classList.toggle("is-selected", selected);
      item.setAttribute("aria-pressed", String(selected));
    });
    for (const [key, field] of Object.entries(detailFields)) {
      const value = key === "priority" ? (node.dataset.crownJewel === "true" ? "Crown jewel" : "Standard component") : node.dataset[key.replace(/-([a-z])/g, (_, char) => char.toUpperCase())];
      if (value !== undefined) field.textContent = value || "Not specified";
    }
    edges.forEach(edge => edge.classList.toggle("is-related", edge.dataset.source === componentId || edge.dataset.target === componentId));
    let visibleCount = 0;
    candidates.forEach(candidate => {
      const related = (candidate.dataset.componentIds || "").split(",").filter(Boolean).includes(componentId);
      candidate.hidden = !related;
      if (related) visibleCount += 1;
    });
    if (noRelated) noRelated.hidden = visibleCount > 0 || candidates.length === 0;
  };
  nodes.forEach(node => {
    node.addEventListener("click", () => chooseNode(node));
    node.addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") { event.preventDefault(); chooseNode(node); }
    });
  });
  if (nodes[0]) chooseNode(nodes[0]);
});

document.querySelectorAll(".asset-inventory-card").forEach(card => {
  const search = card.querySelector("[data-asset-search]");
  const kind = card.querySelector("[data-asset-kind]");
  const rows = [...card.querySelectorAll("[data-asset-row]")];
  const count = card.querySelector("[data-asset-count]");
  const empty = card.querySelector("[data-asset-empty]");
  const filter = () => {
    const query = (search?.value || "").trim().toLocaleLowerCase();
    const selectedKind = (kind?.value || "").toLocaleLowerCase();
    let visible = 0;
    rows.forEach(row => {
      const matches = (!query || (row.dataset.assetSearchValue || "").includes(query)) && (!selectedKind || row.dataset.assetKindValue === selectedKind);
      row.hidden = !matches;
      if (matches) visible += 1;
    });
    if (count) count.textContent = String(visible);
    if (empty) empty.hidden = visible > 0;
  };
  search?.addEventListener("input", filter);
  kind?.addEventListener("change", filter);
  filter();
});

const syncLibraryNav = () => {
  if (!window.location.pathname.includes("/workspace/sections/data")) return;
  const anchor = window.location.hash.replace(/^#/, "") || "reference-snapshots";
  document.querySelectorAll("[data-nav-anchor]").forEach(link => {
    const active = link.dataset.navAnchor === anchor;
    link.classList.toggle("is-active", active);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
};
syncLibraryNav();
window.addEventListener("hashchange", syncLibraryNav);

