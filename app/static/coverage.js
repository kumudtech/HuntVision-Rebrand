const mappedControls = document.querySelector("[data-mapped-controls]");

if (mappedControls) {
  const rows = [...mappedControls.querySelectorAll("[data-mapped-control]")];
  const filter = mappedControls.querySelector("[data-control-filter]");
  const count = mappedControls.querySelector("[data-control-filter-count]");

  function filterControls() {
    let visible = 0;
    for (const row of rows) {
      const selected = filter.value;
      const matches = selected === "all" || row.dataset.mappedControl === selected ||
        (selected === "follow-up" && row.dataset.followUp === "yes");
      row.hidden = !matches;
      if (matches) visible += 1;
    }
    count.textContent = `Showing ${visible} of ${rows.length} controls`;
  }

  mappedControls.querySelector("[data-control-filter-row]").hidden = false;
  filter.addEventListener("change", filterControls);
  filterControls();

  for (const link of mappedControls.querySelectorAll("[data-open-nist-control]")) {
    link.addEventListener("click", () => {
      const control = document.getElementById(link.hash.slice(1));
      const family = control?.closest("[data-control-family]");
      if (!family) return;

      const search = document.querySelector("[data-control-search]");
      if (search?.value) {
        search.value = "";
        search.dispatchEvent(new Event("input"));
      }
      family.open = true;
    });
  }
}
