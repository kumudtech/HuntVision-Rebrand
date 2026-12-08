(() => {
  const source = document.getElementById("architecture-source");
  const editor = document.getElementById("component-editor");
  const componentSearch = document.getElementById("component-search");
  const componentFilter = document.getElementById("component-filter");
  const componentFilterCount = document.getElementById("component-filter-count");
  const flowsPanel = document.getElementById("flows-panel");
  if (!source || !editor || !flowsPanel) return;

  let model;
  try {
    model = JSON.parse(source.value || "{}");
  } catch {
    model = { components: [], flows: [] };
  }
  if (!Array.isArray(model.components)) model.components = [];
  if (!Array.isArray(model.flows)) model.flows = [];

  const make = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const labelInput = (caption, value, onChange, type = "text") => {
    const label = make("label", "mini-field");
    label.append(make("span", "", caption));
    const input = document.createElement(type === "textarea" ? "textarea" : "input");
    if (type !== "textarea") input.type = type;
    input.value = value || "";
    if (type === "textarea") input.rows = 2;
    input.addEventListener("input", () => onChange(input.value));
    label.append(input);
    return label;
  };
  const checkbox = (caption, value, onChange, jewel = false) => {
    const label = make("label", jewel ? "check-row crown-check" : "check-row");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = Boolean(value);
    input.addEventListener("change", () => onChange(input.checked));
    label.append(input, make("span", "", caption));
    return label;
  };
  const selectInput = (caption, value, choices, onChange) => {
    const label = make("label", "mini-field");
    label.append(make("span", "", caption));
    const select = document.createElement("select");
    select.className = "flow-select";
    choices.forEach(choice => {
      const option = document.createElement("option");
      option.value = choice.id;
      option.textContent = choice.name || "Unnamed component";
      select.append(option);
    });
    select.value = value;
    select.addEventListener("change", () => onChange(select.value));
    label.append(select);
    return label;
  };
  const enumInput = (caption, value, choices, onChange) => {
    const label = make("label", "mini-field");
    label.append(make("span", "", caption));
    const select = document.createElement("select");
    select.className = "flow-select";
    choices.forEach(choice => {
      const option = document.createElement("option");
      option.value = choice;
      option.textContent = choice;
      select.append(option);
    });
    select.value = choices.includes(value) ? value : choices[0];
    select.addEventListener("change", () => onChange(select.value));
    label.append(select);
    return label;
  };
  const maestroLayers = [
    ["L1", "Foundation Models"], ["L2", "Data Operations"], ["L3", "Agent Frameworks"],
    ["L4", "Deployment & Infrastructure"], ["L5", "Evaluation & Observability"],
    ["L6", "Security & Compliance"], ["L7", "Agent Ecosystem"],
  ];

  function updateComponentFilters() {
    if (!componentFilterCount) return;
    const query = (componentSearch?.value || "").trim().toLocaleLowerCase();
    const filter = componentFilter?.value || "all";
    let visible = 0;
    for (const card of editor.querySelectorAll(".component-card")) {
      const component = model.components[Number(card.dataset.componentIndex)];
      if (!component) continue;
      const searchable = [component.name, component.kind, component.trust_zone].join(" ").toLocaleLowerCase();
      const needsValue = value => !value?.trim() || ["unknown", "unspecified", "not set"].includes(value.trim().toLocaleLowerCase());
      const needsReview = needsValue(component.trust_zone) || needsValue(component.authentication) || needsValue(component.data_sensitivity);
      const matchesFilter = filter === "all"
        || (filter === "crown" && component.crown_jewel)
        || (filter === "exposed" && component.internet_exposed)
        || (filter === "review" && needsReview);
      const matchesQuery = !query || searchable.includes(query);
      card.hidden = !(matchesFilter && matchesQuery);
      if (!card.hidden) visible += 1;
    }
    const jewels = model.components.filter(item => item.crown_jewel).length;
    const exposed = model.components.filter(item => item.internet_exposed).length;
    componentFilterCount.textContent = `Showing ${visible} of ${model.components.length} · ${jewels} crown jewels · ${exposed} internet-facing`;
  }
  componentSearch?.addEventListener("input", updateComponentFilters);
  componentFilter?.addEventListener("change", updateComponentFilters);

  function render() {
    editor.replaceChildren();
    if (!model.components.length) {
      editor.append(make("div", "empty-state editor-empty", "Upload a diagram to extract architecture components."));
    }
    model.components.forEach((component, index) => {
      const card = make("details", "component-card");
      card.dataset.componentIndex = String(index);
      const summary = make("summary", "component-card-summary");
      const top = make("div", "component-card-top");
      top.append(make("span", "component-number", String(index + 1).padStart(2, "0")));
      const name = make("strong", "", component.name || "Unnamed component");
      const kind = make("span", "component-kind", component.kind || "component");
      top.append(name, kind);
      const summaryStatuses = make("span", "component-summary-statuses");
      const exposedBadge = make("span", "component-status component-status-exposed", "Internet-facing");
      const jewelBadge = make("span", "component-status component-status-jewel", "Crown jewel");
      summaryStatuses.append(exposedBadge, jewelBadge);
      const quickJewel = make("button", "component-quick-jewel", "◇ Mark crown jewel");
      quickJewel.type = "button";
      quickJewel.addEventListener("click", event => {
        event.preventDefault();
        event.stopPropagation();
        component.crown_jewel = !component.crown_jewel;
        syncSummary();
      });
      summary.append(top, summaryStatuses, quickJewel);
      card.append(summary);
      const body = make("div", "component-card-body");
      const fields = make("div", "component-fields");
      fields.append(labelInput("Component name", component.name, value => { component.name = value; name.textContent = value || "Unnamed component"; updateComponentFilters(); }));
      fields.append(labelInput("Type", component.kind, value => { component.kind = value; kind.textContent = value || "component"; updateComponentFilters(); }));
      fields.append(labelInput("Trust zone", component.trust_zone, value => { component.trust_zone = value; updateComponentFilters(); }));
      fields.append(labelInput("Authentication", component.authentication, value => { component.authentication = value; updateComponentFilters(); }));
      fields.append(labelInput("Data sensitivity", component.data_sensitivity, value => { component.data_sensitivity = value; updateComponentFilters(); }));
      fields.append(labelInput("Additional context", component.details, value => { component.details = value; }));
      body.append(fields);
      if (!Array.isArray(component.maestro_layers)) component.maestro_layers = [];
      if (typeof component.cloud_provider !== "string") component.cloud_provider = "";
      if (typeof component.cloud_service_model !== "string") component.cloud_service_model = "";
      if (typeof component.business_impact !== "string") component.business_impact = "";
      if (typeof component.existing_controls !== "string") component.existing_controls = "";
      const maestro = make("details", "component-maestro");
      maestro.append(make("summary", "", "Cloud, business impact & MAESTRO context · optional"));
      const contextFields = make("div", "maestro-context-fields");
      contextFields.append(labelInput("Cloud provider / environment", component.cloud_provider, value => { component.cloud_provider = value; }));
      contextFields.append(labelInput("Cloud service model", component.cloud_service_model, value => { component.cloud_service_model = value; }));
      contextFields.append(labelInput("Business impact if compromised", component.business_impact, value => { component.business_impact = value; }, "textarea"));
      contextFields.append(labelInput("Existing controls or evidence", component.existing_controls, value => { component.existing_controls = value; }, "textarea"));
      maestro.append(contextFields);
      maestro.append(make("div", "flows-heading maestro-map-heading", "MAESTRO layers · select only when relevant to this AI system"));
      const layerList = make("div", "maestro-layer-list");
      maestroLayers.forEach(([id, name]) => {
        const item = checkbox(`${id} · ${name}`, component.maestro_layers.includes(id), checked => {
          component.maestro_layers = checked
            ? [...new Set([...component.maestro_layers, id])]
            : component.maestro_layers.filter(value => value !== id);
        });
        item.classList.add("maestro-layer-check");
        layerList.append(item);
      });
      maestro.append(layerList);
      body.append(maestro);
      const flags = make("div", "component-flags");
      flags.append(checkbox("Internet-facing", component.internet_exposed, value => { component.internet_exposed = value; syncSummary(); }));
      flags.append(checkbox("Crown jewel", component.crown_jewel, value => { component.crown_jewel = value; syncSummary(); }, true));
      body.append(flags);
      card.append(body);

      function syncSummary() {
        exposedBadge.hidden = !component.internet_exposed;
        jewelBadge.hidden = !component.crown_jewel;
        quickJewel.setAttribute("aria-pressed", String(Boolean(component.crown_jewel)));
        quickJewel.textContent = component.crown_jewel ? "− Unmark" : "◇ Mark crown jewel";
        quickJewel.setAttribute("aria-label", `${component.crown_jewel ? "Remove" : "Mark"} ${component.name || "unnamed component"} as a crown jewel`);
        quickJewel.classList.toggle("is-selected", Boolean(component.crown_jewel));
        updateComponentFilters();
      }
      syncSummary();
      editor.append(card);
    });
    updateComponentFilters();

    flowsPanel.replaceChildren();
    if (!model.components.length) return;
    flowsPanel.append(make("h3", "flows-heading", `Connections (${model.flows.length})`));
    if (!model.flows.length) {
      flowsPanel.append(make("p", "muted flow-empty", "No connections added. Review the diagram and describe important data flows."));
    }
    const list = make("div", "flow-list");
    const componentById = new Map(model.components.map(item => [item.id, item]));
    model.flows.forEach(flow => {
      if (!flow.data_sensitivity) flow.data_sensitivity = "Unknown";
      if (!flow.transport_protection) flow.transport_protection = "Unknown";
      if (typeof flow.crosses_trust_boundary !== "boolean") {
        const fromZone = componentById.get(flow.source)?.trust_zone?.trim() || "";
        const toZone = componentById.get(flow.target)?.trust_zone?.trim() || "";
        flow.crosses_trust_boundary = Boolean(fromZone && toZone && fromZone.toLocaleLowerCase() !== toZone.toLocaleLowerCase());
      }
      if (typeof flow.purpose !== "string") flow.purpose = "";
      if (typeof flow.data_type !== "string") flow.data_type = "";
      if (typeof flow.protocol !== "string") flow.protocol = "";
      if (typeof flow.authentication !== "string") flow.authentication = "";
      const row = make("div", "flow-row");
      row.append(selectInput("From", flow.source, model.components, value => { flow.source = value; render(); }));
      row.append(make("span", "flow-arrow", "→"));
      row.append(selectInput("To", flow.target, model.components, value => { flow.target = value; render(); }));
      row.append(labelInput("Flow description", flow.label, value => { flow.label = value; }));
      const remove = make("button", "button button-quiet flow-remove", "Remove");
      remove.type = "button";
      remove.addEventListener("click", () => {
        model.flows = model.flows.filter(item => item !== flow);
        render();
      });
      row.append(remove);
      const context = make("details", "flow-context");
      const summary = make("summary", "", "Data and security context · review before analysis");
      const fields = make("div", "flow-context-fields");
      fields.append(labelInput("Purpose", flow.purpose, value => { flow.purpose = value; }));
      fields.append(labelInput("Data type", flow.data_type, value => { flow.data_type = value; }));
      fields.append(enumInput("Data sensitivity", flow.data_sensitivity, ["Unknown", "Public", "Internal", "Confidential", "Restricted"], value => { flow.data_sensitivity = value; }));
      fields.append(labelInput("Protocol", flow.protocol, value => { flow.protocol = value; }));
      fields.append(enumInput("Transport protection", flow.transport_protection, ["Unknown", "Encrypted", "Unencrypted"], value => { flow.transport_protection = value; }));
      fields.append(labelInput("Flow authentication", flow.authentication, value => { flow.authentication = value; }));
      fields.append(checkbox("Crosses a trust boundary", flow.crosses_trust_boundary, value => { flow.crosses_trust_boundary = value; }));
      context.append(summary, fields);
      const card = make("div", "flow-card");
      card.append(row, context);
      list.append(card);
    });
    flowsPanel.append(list);

    const addRow = make("div", "flow-add-row");
    const first = model.components[0].id;
    const second = (model.components[1] || model.components[0]).id;
    addRow.dataset.source = first;
    addRow.dataset.target = second;
    const from = selectInput("From", first, model.components, value => { addRow.dataset.source = value; });
    const to = selectInput("To", second, model.components, value => { addRow.dataset.target = value; });
    const description = labelInput("Flow description", "", value => { addRow.dataset.label = value; });
    const add = make("button", "button button-secondary flow-add", "Add connection");
    add.type = "button";
    add.disabled = model.components.length < 2;
    add.addEventListener("click", () => {
      const sourceZone = componentById.get(addRow.dataset.source)?.trust_zone?.trim() || "";
      const targetZone = componentById.get(addRow.dataset.target)?.trust_zone?.trim() || "";
      model.flows.push({
        id: `manual-flow-${Date.now()}-${model.flows.length + 1}`,
        source: addRow.dataset.source,
        target: addRow.dataset.target,
        label: addRow.dataset.label || "",
        purpose: "",
        data_type: "",
        data_sensitivity: "Unknown",
        protocol: "",
        transport_protection: "Unknown",
        authentication: "",
        crosses_trust_boundary: Boolean(sourceZone && targetZone && sourceZone.toLocaleLowerCase() !== targetZone.toLocaleLowerCase()),
      });
      render();
    });
    addRow.append(from, make("span", "flow-arrow", "→"), to, description, add);
    flowsPanel.append(addRow);
  }

  document.querySelectorAll("form[data-architecture-submit]").forEach(form => {
    form.addEventListener("submit", event => {
      const action = event.submitter?.formAction || form.action;
      const buildingHunt = action.endsWith("/hunt");
      if (!model.components.length && buildingHunt) {
        event.preventDefault();
        window.alert("Upload and review an architecture before building the hunt plan.");
        return;
      }
      const jewels = model.components.filter(item => item.crown_jewel);
      if (!jewels.length && buildingHunt) {
        event.preventDefault();
        window.alert("Select at least one crown jewel before building the hunt plan.");
        return;
      }
      form.querySelector('[name="architecture"]').value = JSON.stringify(model);
      form.querySelector('[name="business_context"]').value = document.getElementById("business-context")?.value || "";
    });
  });
  render();
})();
