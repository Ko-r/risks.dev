// Homepage behavior: copy buttons and the live search, which calls this
// site's own MCP endpoint.
const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...children) => {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
};

for (const button of document.querySelectorAll(".copy")) {
  if (!navigator.clipboard) break;
  button.hidden = false;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(button.parentElement.querySelector("code").textContent);
      button.textContent = "Copied";
    } catch {
      button.textContent = "Couldn't copy";
    }
    setTimeout(() => (button.textContent = "Copy"), 2000);
  });
}

// A search the server can't use, such as one with only general words. Its
// message says what to change, so it's shown as it is.
class InputError extends Error {}

let nextId = 1;
async function callTool(name, args) {
  const res = await fetch("/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: nextId++, method: "tools/call", params: { name, arguments: args } }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const reply = await res.json();
  const text = reply.result?.content?.[0]?.text;
  if (!text) throw new Error("no result");
  if (reply.result.isError) throw new InputError(text);
  return text;
}

const parseResults = (text) =>
  [...text.matchAll(/^- (\S+) \[(.*?)\]\n {2}(.*)$/gm)].map(([, name, subject, description]) => ({ name, subject, description }));

function resultItem({ name, subject, description }) {
  const read = el("button", { type: "button", className: "read" });
  const item = el("li", {},
    el("h3", { textContent: name }),
    el("p", { className: "subject", textContent: subject }),
    el("p", { className: "desc", textContent: description }),
    read);
  const setOpen = (open) => {
    item.classList.toggle("open", open);
    read.textContent = open ? "Close guide" : "Read guide";
    read.setAttribute("aria-label", `${read.textContent}: ${name}`);
    read.setAttribute("aria-expanded", String(open));
  };
  setOpen(false);

  let guide;
  read.addEventListener("click", async () => {
    if (!guide) {
      read.disabled = true;
      try {
        const text = await callTool("get_skill", { name });
        const body = text.replace(/\r/g, "").replace(/^---\n[\s\S]*?\n---\n+/, "");
        guide = el("pre", { className: "guide", textContent: body, tabIndex: 0, hidden: true });
        item.append(guide);
      } catch {
        $("status").textContent = "That guide didn't load. Try again in a moment.";
        return;
      } finally {
        read.disabled = false;
      }
    }
    guide.hidden = !guide.hidden;
    setOpen(!guide.hidden);
  });
  return item;
}

let latest = 0;
async function show(args, describe) {
  const run = ++latest;
  $("status").textContent = "Searching…";
  $("results").replaceChildren();
  try {
    const results = parseResults(await callTool("search_skills", args));
    if (run !== latest) return;
    $("status").textContent = results.length ? describe(results.length) : "No guides matched. Try fewer or different words.";
    $("results").replaceChildren(...results.map(resultItem));
  } catch (e) {
    if (run === latest) $("status").textContent = e instanceof InputError ? e.message.replace(/^query\b/, "Your search") : "The search didn't go through. Check your connection and try again.";
  }
}

$("search").addEventListener("submit", (event) => {
  event.preventDefault();
  const query = $("q").value.trim();
  if (!query) {
    $("status").textContent = "Type what you're trying to do, then search.";
    $("q").focus();
    return;
  }
  show({ query }, (n) => (n === 1 ? "1 guide found." : `Top ${n} guides for "${query}".`));
});

for (const button of document.querySelectorAll("[data-subject]")) {
  button.addEventListener("click", () => {
    const { subject, label, count } = button.dataset;
    $("q").value = "";
    $("try").scrollIntoView();
    // The search ignores the word "skills", so this lists the subject's guides.
    show({ query: "skills", subdomain: subject, limit: 25 }, (n) =>
      n < Number(count)
        ? `${label}: showing ${n} of ${count} guides. Search to find the rest.`
        : `${label}: ${n} ${n === 1 ? "guide" : "guides"}.`);
  });
}
