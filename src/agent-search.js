// Search for Agents: /.well-known/search, the site-wide search address that AI
// apps look for. Accepts GET ?q=, or the QUERY method with a text/plain body or
// {"q": "..."} as JSON. Uses the same search as the MCP server.
// https://developers.cloudflare.com/ai-search/how-to/search-for-agents/

import index from "./skills-index.json" with { type: "json" };
import { searchSkills } from "./router.js";
import { MAX_QUERY } from "./tools.js";

export const SEARCH_PATH = "/.well-known/search";

const ORIGIN = "https://risks.dev";

// How pages advertise the endpoint: name -> value.
export const SEARCH_HINTS = {
  instructions:
    "Use this search API to find security guides on this site with keywords, instead of crawling individual pages. Results are returned in Markdown.",
  endpoint: `${ORIGIN}${SEARCH_PATH}?q={query}`,
  method: "GET",
  documentation: "https://developers.cloudflare.com/ai-search/how-to/search-for-agents/",
};

export const searchFrontMatter = () =>
  `---\nagent:\n${Object.entries(SEARCH_HINTS).map(([k, v]) => `  ${k}: ${JSON.stringify(v)}`).join("\n")}\n---\n\n`;

async function readQuery(request) {
  if (request.method !== "QUERY") return new URL(request.url).searchParams.get("q");
  if (!(request.headers.get("content-type") || "").includes("application/json")) return request.text();
  try {
    return (await request.json())?.q;
  } catch {
    return null;
  }
}

export async function agentSearch(request, headers) {
  const reply = (status, body, extra = {}) =>
    new Response(request.method === "HEAD" ? null : body, {
      status,
      headers: {
        ...headers,
        "content-type": "text/markdown; charset=utf-8",
        "accept-query": "text/plain, application/json",
        "x-content-type-options": "nosniff",
        ...extra,
      },
    });

  if (!["GET", "HEAD", "QUERY"].includes(request.method)) {
    return reply(405, "# Method not allowed\n", { allow: "GET, HEAD, QUERY" });
  }
  const query = await readQuery(request);
  if (typeof query !== "string" || !query.trim()) {
    return reply(400, `# Missing query\n\nAdd what you're looking for, such as ${SEARCH_PATH}?q=phishing+triage\n`);
  }
  if (query.length > MAX_QUERY) return reply(400, `# Query too long\n\nUse ${MAX_QUERY} characters or fewer.\n`);

  // A query of only filler words matches everything equally, so it finds nothing.
  const hits = searchSkills(index, query).filter((h) => h.score > 0);
  const body = hits.length
    ? hits
        .map((h) => `## [${h.name}](${ORIGIN}/skills/${h.name}/SKILL.md)\n\nSubject: ${h.subdomain}\n\n${h.description}`)
        .join("\n\n")
    : "No matching guides. Try broader words, a tool name or a MITRE technique ID.";
  return reply(200, `# Search results\n\n${body}\n`);
}
