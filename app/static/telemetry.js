const telemetryFilter = document.getElementById("telemetry-filter");
if (telemetryFilter) {
  const rows = [...document.querySelectorAll("[data-telemetry-state]")];
  const count = document.querySelector("[data-telemetry-filter-count]");

  function filterTelemetry() {
    const state = telemetryFilter.value;
    let visible = 0;
    for (const row of rows) {
      const matches = state === "all" || state === row.dataset.telemetryState;
      row.hidden = !matches;
      if (matches) visible += 1;
    }
    count.textContent = `Showing ${visible} of ${rows.length} sources`;
  }

  document.querySelector("[data-telemetry-filter-row]").hidden = false;
  telemetryFilter.addEventListener("change", filterTelemetry);
  filterTelemetry();
}
