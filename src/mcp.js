// MCP server core — transport-agnostic. Handles one JSON-RPC message and
// returns a JSON-RPC reply (or null for notifications). The Worker wraps this
// in HTTP; the local test calls it directly.

import { searchSkills, listSubdomains, getSkillMeta } from "./router.js";

export const SERVER_INFO = { name: "security-skills", title: "Security Skills", version: "0.2.0" };

// Attribution for the Apache-2.0 skills library this server redistributes.
export const SOURCE = {
  name: "Anthropic-Cybersecurity-Skills",
  author: "mukul975",
  url: "https://github.com/mukul975/Anthropic-Cybersecurity-Skills",
  license: "Apache-2.0",
};
export const PROTOCOL_VERSION = "2025-06-18";
export const INSTRUCTIONS = `A read-only library of security skill guides. Skill content: ${SOURCE.name} by ${SOURCE.author} (${SOURCE.url}), licensed under ${SOURCE.license}.`;
export const MAX_QUERY = 500;

const TOOLS = [
  {
    name: "search_skills",
    title: "Search security skills",
    annotations: { title: "Search security skills", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description:
      "Find the security skills that fit a task. Returns a short, ranked list (name, description, subdomain), so you pull in only what's relevant. Call get_skill with a name to read the full instructions.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "What you're trying to do, e.g. 'review an IAM policy for privilege escalation', or a MITRE ATT&CK/ATLAS id like T1555 or AML.T0051.",
        },
        subdomain: {
          type: "string",
          description: "Optional filter, e.g. cloud-security, threat-hunting, web-application-security. Use list_subdomains to see them.",
        },
        limit: { type: "integer", minimum: 1, maximum: 25, description: "Max results (1-25, default 8)." },
      },
      required: ["query"],
    },
  },
  {
    name: "get_skill",
    title: "Read a security skill",
    annotations: { title: "Read a security skill", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description:
      "Read one skill's full instructions by name (the exact name from search_skills). Returns the SKILL.md text: when to use it, the steps, the tools it points to, and how to read the output. The customer's own AI runs any tools on the customer's machine; this server runs nothing.",
    inputSchema: {
      type: "object",
      properties: { name: { type: "string", description: "Exact skill name." } },
      required: ["name"],
    },
  },
  {
    name: "list_subdomains",
    title: "List security subdomains",
    annotations: { title: "List security subdomains", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description:
      "List the security subdomains in the catalog with a skill count for each, so you can narrow a search_skills call.",
    inputSchema: { type: "object", properties: {} },
  },
];

function ok(id, result) {
  return { jsonrpc: "2.0", id, result };
}
function err(id, code, message) {
  return { jsonrpc: "2.0", id, error: { code, message } };
}
function toolText(text) {
  return { content: [{ type: "text", text }] };
}

function searchProblem({ query, subdomain }) {
  if (typeof query !== "string" || !query.trim()) return "query is required, as text.";
  if (query.length > MAX_QUERY) return `query is too long. Use ${MAX_QUERY} characters or fewer.`;
  if (subdomain != null && typeof subdomain !== "string") return "subdomain must be text. Use list_subdomains to see them.";
  return null;
}

// store: async (name) => string|null  (the full SKILL.md text)
export async function handleMessage(msg, { index, store, info = SERVER_INFO }) {
  if (!msg || msg.jsonrpc !== "2.0") return err(msg?.id ?? null, -32600, "Invalid Request");
  const { id, method, params } = msg;
  const isNotification = id === undefined || id === null;

  switch (method) {
    case "initialize":
      return ok(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: info,
        instructions: INSTRUCTIONS,
      });
    case "notifications/initialized":
      return null; // notification, no reply
    case "ping":
      return ok(id, {});
    case "tools/list":
      return ok(id, { tools: TOOLS });
    case "tools/call": {
      const name = params?.name;
      if (typeof name !== "string") return err(id, -32602, "Invalid params: the tool name is missing");
      const args = params?.arguments || {};
      try {
        if (name === "search_skills") {
          const problem = searchProblem(args);
          if (problem) return ok(id, { ...toolText(problem), isError: true });
          const hits = searchSkills(index, args.query, { limit: args.limit, subdomain: args.subdomain });
          if (hits.length === 0)
            return ok(id, toolText("No matching skills. Try list_subdomains, or broader words."));
          const body = hits
            .map((h) => `- ${h.name} [${h.subdomain || "—"}]\n  ${h.description}`)
            .join("\n");
          return ok(id, toolText(`${hits.length} matching skill(s):\n\n${body}`));
        }
        if (name === "get_skill") {
          if (typeof args.name !== "string" || !args.name.trim())
            return ok(id, { ...toolText("name is required, as text. Use search_skills to find it."), isError: true });
          if (!getSkillMeta(index, args.name))
            return ok(id, { ...toolText(`No skill named "${args.name}". Use search_skills to find the exact name.`), isError: true });
          const text = await store(args.name);
          if (!text)
            return ok(id, { ...toolText(`Skill "${args.name}" is in the index but its text isn't loaded yet.`), isError: true });
          return ok(id, toolText(text));
        }
        if (name === "list_subdomains") {
          const subs = listSubdomains(index);
          return ok(id, toolText(subs.map((s) => `${s.subdomain} (${s.count})`).join("\n")));
        }
        return ok(id, { ...toolText(`Unknown tool: ${name}`), isError: true });
      } catch (e) {
        return ok(id, { ...toolText(`Tool error: ${e.message}`), isError: true });
      }
    }
    default:
      if (isNotification) return null;
      return err(id, -32601, `Method not found: ${method}`);
  }
}
