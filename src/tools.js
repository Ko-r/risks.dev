// The MCP tools: what each one accepts and what it returns. All of them only read.

import { countValues, DEFAULT_LIMIT, getSkillMeta, listSubdomains, MAX_LIMIT, relatedSkills, searchSkills, tokenize } from "./router.js";
import { badParams } from "./rpc.js";

export const MAX_QUERY = 500;

// framework -> the guide field that holds its IDs, and what to call them
const FRAMEWORKS = {
  "mitre-attack": ["mitre_attack", "MITRE ATT&CK techniques"],
  "mitre-atlas": ["atlas_techniques", "MITRE ATLAS techniques (attacks on AI)"],
  "nist-csf": ["nist_csf", "NIST Cybersecurity Framework IDs"],
  "nist-ai-rmf": ["nist_ai_rmf", "NIST AI Risk Management Framework IDs"],
};

const text = (description) => ({ type: "string", description });
const limit = (max, usual) => ({ type: "integer", minimum: 1, maximum: max, description: `Most results to return (1-${max}, default ${usual}).` });

function tool(name, title, description, properties = {}, required) {
  return {
    name,
    title,
    annotations: { title, readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description,
    inputSchema: { type: "object", properties, ...(required && { required }) },
  };
}

export const TOOLS = [
  tool(
    "search_skills",
    "Search security guides",
    "Search risks.dev's step-by-step security guides by task, tool, topic or MITRE ATT&CK/ATLAS ID. Returns a ranked list with each guide's name, subject and description.",
    {
      query: text("What the guide should be about, such as 'investigate Kubernetes audit logs', or an ID such as T1555 or AML.T0051."),
      subdomain: text("Only search one subject, such as cloud-security. list_subdomains has the names."),
      limit: limit(MAX_LIMIT, DEFAULT_LIMIT),
    },
    ["query"]
  ),
  tool(
    "get_skill",
    "Read a security guide",
    "Return the text of one guide: when it applies, what it needs, the steps and the tools it mentions. Takes the exact name from search_skills.",
    { name: text("The guide's exact name, such as analyzing-kubernetes-audit-logs.") },
    ["name"]
  ),
  tool(
    "list_subdomains",
    "List security subjects",
    "List the library's subjects and how many guides each has. A subject's name can narrow a search in search_skills."
  ),
  tool(
    "list_tags",
    "List guide tags",
    "List the topics and tools that guides are tagged with, most used first, and how many guides have each. A tag works as a search in search_skills.",
    {
      query: text("Only tags that contain this text, such as kubernetes."),
      limit: limit(200, 50),
    }
  ),
  tool(
    "list_techniques",
    "List technique and control IDs",
    "List the MITRE ATT&CK, MITRE ATLAS, NIST CSF or NIST AI RMF IDs that guides are labelled with, most used first, and how many guides have each. An ID works as a search in search_skills.",
    {
      framework: { ...text("Which IDs to list (default mitre-attack)."), enum: Object.keys(FRAMEWORKS) },
      query: text("Only IDs that contain this text, such as T1059."),
      limit: limit(200, 50),
    }
  ),
  tool(
    "related_skills",
    "Find related guides",
    "Return the guides most like one you name, judged by the less common tags and words they share. The list has the same format as search_skills.",
    { name: text("The exact name of the guide to start from."), limit: limit(10, 5) },
    ["name"]
  ),
];

// A problem the caller can fix, such as a limit that's too high. It goes back as
// a tool result, so the AI app sees it and can try again.
class InputProblem extends Error {}

function checkLimit(value, max, usual) {
  if (value === undefined || value === null) return usual;
  const n = typeof value === "string" && /^\d+$/.test(value) ? Number(value) : value;
  if (!Number.isInteger(n) || n < 1 || n > max) throw new InputProblem(`limit must be a whole number from 1 to ${max}.`);
  return n;
}

function checkText(value, name) {
  if (value === undefined || value === null) return "";
  if (typeof value !== "string") throw new InputProblem(`${name} must be text.`);
  if (value.length > MAX_QUERY) throw new InputProblem(`${name} is too long. Use ${MAX_QUERY} characters or fewer.`);
  return value.trim();
}

function checkRequired(value, name, hint = "") {
  const found = checkText(value, name);
  if (!found) throw new InputProblem(`${name} is required, as text.${hint}`);
  return found;
}

function checkGuide(index, value) {
  const name = checkRequired(value, "name", " Use search_skills to find it.");
  if (!getSkillMeta(index, name)) throw new InputProblem(`No guide named "${name.slice(0, 100)}". Use search_skills to find the exact name.`);
  return name;
}

const number = (n) => n.toLocaleString("en-US");
const guideList = (guides) => guides.map((g) => `- ${g.name} [${g.subdomain || "—"}]\n  ${g.description}`).join("\n");
const READ_ONE = "Read one with get_skill, or as a web page at https://risks.dev/wiki/guides/{name}";

// Lists values with their counts, and says so when some are left out.
function countedList(what, found, max) {
  if (!found.length) return `No ${what} match. Try shorter text, or leave out query to see the most used.`;
  const shown = found.slice(0, max);
  const heading =
    shown.length < found.length
      ? `Showing ${number(shown.length)} of ${number(found.length)} ${what}, most used first. Use query to narrow the list, or a higher limit:`
      : `${number(found.length)} ${what}, most used first:`;
  return `${heading}\n\n${shown.map(({ value, count }) => `${value} (${count})`).join("\n")}`;
}

// Each one gets the caller's input and the library, and returns the reply's text.
const RUN = {
  search_skills({ query, subdomain, limit }, { index }) {
    const words = checkRequired(query, "query");
    const subject = checkText(subdomain, "subdomain").toLowerCase();
    const max = checkLimit(limit, MAX_LIMIT, DEFAULT_LIMIT);
    const inSubject = subject && listSubdomains(index).find((s) => s.subdomain === subject);
    if (subject && !inSubject) throw new InputProblem(`No subject named "${subject.slice(0, 100)}". Use list_subdomains to see the names.`);

    if (!tokenize(words).length) {
      if (!subject) throw new InputProblem("That search has only general words. Say what the guide should be about, in English: a task, tool, topic or technique ID.");
      const guides = searchSkills(index, words, { limit: max, subdomain: subject });
      return `${guides.length} of ${inSubject.count} guides in ${subject}, A to Z:\n\n${guideList(guides)}\n\n${READ_ONE}`;
    }
    const guides = searchSkills(index, words, { limit: max, subdomain: subject });
    if (!guides.length) return "No matching guides. Try broader words, another name for the tool or topic, or list_subdomains to see what's covered.";
    return `${guides.length} matching ${guides.length === 1 ? "guide" : "guides"}, best first:\n\n${guideList(guides)}\n\n${READ_ONE}`;
  },

  async get_skill({ name }, { index, store }) {
    const guide = checkGuide(index, name);
    const body = await store(guide);
    if (!body) throw new InputProblem(`The text of "${guide}" isn't available right now. Try again in a moment.`);
    return body;
  },

  list_subdomains(_, { index }) {
    return listSubdomains(index).map((s) => `${s.subdomain} (${s.count})`).join("\n");
  },

  list_tags({ query, limit }, { index }) {
    // "incident response" finds "incident-response".
    const plain = (s) => s.toLowerCase().replace(/[\s_-]+/g, "-");
    const wanted = plain(checkText(query, "query"));
    const max = checkLimit(limit, 200, 50);
    const found = countValues(index, (g) => g.tags.map((t) => t.toLowerCase())).filter(({ value }) => plain(value).includes(wanted));
    return countedList("tags", found, max);
  },

  list_techniques({ framework, query, limit }, { index }) {
    const chosen = checkText(framework, "framework").toLowerCase() || "mitre-attack";
    if (!Object.hasOwn(FRAMEWORKS, chosen)) throw new InputProblem(`framework must be one of: ${Object.keys(FRAMEWORKS).join(", ")}.`);
    const [field, what] = FRAMEWORKS[chosen];
    const wanted = checkText(query, "query").toUpperCase();
    const max = checkLimit(limit, 200, 50);
    const found = countValues(index, (g) => g[field]).filter(({ value }) => value.toUpperCase().includes(wanted));
    return `${countedList(what, found, max)}\n\nThe labels come from the guides' authors. Some are broad, so check that a guide fits.`;
  },

  related_skills({ name, limit }, { index }) {
    const guide = checkGuide(index, name);
    const guides = relatedSkills(index, guide, checkLimit(limit, 10, 5));
    if (!guides.length) return `No guides share anything uncommon with ${guide}. Try search_skills.`;
    return `${guides.length} ${guides.length === 1 ? "guide" : "guides"} like ${guide}, closest first:\n\n${guideList(guides)}\n\n${READ_ONE}`;
  },
};

export async function callTool(params, ctx) {
  const { name, arguments: input } = params ?? {};
  if (typeof name !== "string") throw badParams("the tool name is missing");
  if (!Object.hasOwn(RUN, name)) throw badParams(`unknown tool "${name.slice(0, 100)}"`);
  if (input !== undefined && input !== null && (typeof input !== "object" || Array.isArray(input))) {
    throw badParams("arguments must be an object");
  }
  try {
    return { content: [{ type: "text", text: await RUN[name](input ?? {}, ctx) }] };
  } catch (e) {
    const known = e instanceof InputProblem;
    // Only the kind of error is logged: its message could repeat what someone searched for.
    if (!known) console.error(`${name} failed: ${e?.name}`);
    return { content: [{ type: "text", text: known ? e.message : "The server hit a problem with that request. Try again in a moment." }], isError: true };
  }
}
