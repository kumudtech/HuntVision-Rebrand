const controlSearch = document.querySelector("[data-control-search]");
const controlFamilies = [...document.querySelectorAll("[data-control-family]")];

if (controlSearch && controlFamilies.length) {
  controlSearch.addEventListener("input", () => {
    const query = controlSearch.value.trim().toLowerCase();
    for (const family of controlFamilies) {
      const controls = [...family.querySelectorAll("[data-control-record]")];
      let visible = 0;
      for (const control of controls) {
        const match = query === "" || control.dataset.search.includes(query);
        control.hidden = !match;
        if (match) visible += 1;
      }
      family.hidden = query !== "" && visible === 0;
      if (query !== "" && visible > 0) family.open = true;
    }
  });
}
