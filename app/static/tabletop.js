document.querySelectorAll("[data-tabletop-route]").forEach(route => {
  const steps = [...route.querySelectorAll("[data-tabletop-steps] > li")];
  if (steps.length < 2) return;

  const controls = route.querySelector("[data-tabletop-controls]");
  const progress = route.querySelector("[data-tabletop-progress]");
  const previous = route.querySelector("[data-tabletop-prev]");
  const next = route.querySelector("[data-tabletop-next]");
  const picker = route.querySelector("[data-tabletop-picker]");
  const jump = picker.querySelector("[data-tabletop-jump]");
  let current = 0;
  function showStep() {
    steps.forEach((step, index) => { step.hidden = index !== current; });
    const stepName = steps[current].querySelector("strong").textContent;
    progress.textContent = `Step ${current + 1} of ${steps.length} · ${stepName}`;
    jump.value = String(current);
    previous.setAttribute("aria-disabled", String(current === 0));
    next.setAttribute("aria-disabled", String(current === steps.length - 1));
  }
  previous.addEventListener("click", () => {
    if (current === 0) return;
    current -= 1;
    showStep();
  });
  next.addEventListener("click", () => {
    if (current === steps.length - 1) return;
    current += 1;
    showStep();
  });
  jump.addEventListener("change", () => {
    current = Number(jump.value);
    showStep();
  });
  picker.hidden = false;
  controls.hidden = false;
  showStep();
});

const tabletopForm = document.querySelector("[data-tabletop-form]");
if (tabletopForm) {
  const routes = [...tabletopForm.querySelectorAll("[data-tabletop-route]")];
  const filter = tabletopForm.querySelector("[data-route-filter]");
  const count = tabletopForm.querySelector("[data-route-count]");
  const empty = tabletopForm.querySelector("[data-route-empty]");

  function filterRoutes() {
    const selected = filter.value;
    let visible = 0;
    for (const route of routes) {
      const matches = selected === "all" ||
        (selected === "flagged" && Number(route.dataset.flagged) > 0) ||
        (selected === "boundary" && Number(route.dataset.boundary) > 0) ||
        (selected === "unreviewed" && route.dataset.reviewStatus === "Needs review");
      route.hidden = !matches;
      if (matches) visible += 1;
    }
    count.textContent = `Showing ${visible} of ${routes.length} paths`;
    empty.hidden = visible !== 0;
  }

  tabletopForm.querySelector("[data-route-filter-row]").hidden = false;
  filter.addEventListener("change", filterRoutes);
  filterRoutes();
}
