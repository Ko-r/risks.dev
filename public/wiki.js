// Filter box on the wiki's long lists.
const form = document.querySelector(".filter");
const input = document.getElementById("filter");
const status = document.getElementById("filter-status");
const items = [...document.querySelectorAll("#list > li")];

function apply() {
  const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
  let shown = 0;
  for (const item of items) {
    item.hidden = !words.every((w) => item.dataset.find.includes(w));
    if (!item.hidden) shown++;
  }
  status.textContent = words.length ? `${shown} of ${items.length} shown.` : "";
}

input.value = new URLSearchParams(location.search).get("filter") || "";
form.hidden = false;
form.addEventListener("submit", (event) => event.preventDefault());
input.addEventListener("input", apply);
apply();
