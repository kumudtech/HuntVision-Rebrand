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

document.querySelectorAll(".profile-search").forEach(input => {
  const picker = input.closest(".profile-picker");
  const options = picker ? [...picker.querySelectorAll("[data-profile-option]")] : [];
  input.addEventListener("input", () => {
    const query = input.value.trim().toLowerCase();
    for (const option of options) {
      option.hidden = query !== "" && !option.dataset.search.includes(query);
    }
  });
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
  let storedCollapsed = false;
  try { storedCollapsed = localStorage.getItem("huntvision-sidebar-collapsed") === "true"; } catch { /* Use the expanded navigation when storage is unavailable. */ }
  const applyCollapsed = collapsed => {
    const desktop = window.innerWidth > 1100;
    document.body.classList.toggle("sidebar-collapsed", Boolean(collapsed && desktop));
    appSidebar.querySelectorAll(".sidebar-nav-group").forEach(group => {
      const summary = group.querySelector(".sidebar-nav-label");
      const label = group.querySelector(".sidebar-nav-label-copy");
      if (summary && label) summary.title = collapsed && desktop ? label.textContent.trim() : "";
    });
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
