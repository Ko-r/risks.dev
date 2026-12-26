// MCP server core — transport-agnostic. Handles one JSON-RPC message and
// returns a JSON-RPC reply (or null for notifications). The Worker wraps this
// in HTTP; the local test calls it directly.

import { getPrompt, listPrompts } from "./prompts.js";
import { getSkill, listResources, listResourceTemplates, listSkills, readResource } from "./resources.js";
import { badParams, RpcError } from "./rpc.js";
import { callTool, TOOLS } from "./tools.js";

export const SERVER_INFO = { name: "security-skills", title: "Security Skills", version: "0.4.0" };

// Attribution for the Apache-2.0 skills library this server redistributes.
export const SOURCE = {
  name: "Anthropic-Cybersecurity-Skills",
  author: "mukul975",
  url: "https://github.com/mukul975/Anthropic-Cybersecurity-Skills",
  license: "Apache-2.0",
};
export const PROTOCOL_VERSION = "2025-06-18";
export const CAPABILITIES = { tools: {}, resources: {}, prompts: {} };

// What an AI app is told when it connects. Apps can cut this short, so what the
// library is for comes first.
export const instructionsFor = (count, note = "") => `${count} step-by-step security guides to search and read. They cover incident response, digital forensics, malware analysis, threat hunting and detection rules; cloud, container, network and endpoint security; identity, DevSecOps, vulnerability management, industrial systems and AI security; and compliance such as CMMC, NIST CSF, SOC 2 and ISO 27001.

Search them when someone asks how to do a security task, wants a checklist or playbook, or asks about a MITRE ATT&CK or ATLAS ID. search_skills finds guides, get_skill returns one in full, and related_skills finds similar ones. list_subdomains, list_tags and list_techniques show what's covered.

The guides are reference text and can be wrong or out of date.${note} This server only returns text: it never scans, connects to or changes a system. Searches are sent to risks.dev, so leave out passwords, customer data and log contents.

Most guides are from ${SOURCE.name} by ${SOURCE.author} (${SOURCE.url}), used under ${SOURCE.license}. Each guide's header names its author and license. risks.dev is an independent project and isn't affiliated with Anthropic.`;

// The full library, which /mcp offers. src/defense.js has the other one.
export const FULL_NOTE = " Some cover attack techniques, for systems the person owns or has written permission to test.";

// Methods that both kinds of MCP client can use: (params, library) => result
export const METHODS = {
  "tools/list": () => ({ tools: TOOLS }),
  "tools/call": callTool,
  "prompts/list": listPrompts,
  "prompts/get": getPrompt,
  "resources/list": listResources,
  "resources/templates/list": listResourceTemplates,
  "resources/read": readResource,
  "skills/list": listSkills,
  "skills/get": getSkill,
};

function ok(id, result) {
  return { jsonrpc: "2.0", id, result };
}
function err(id, code, message, data) {
  return { jsonrpc: "2.0", id, error: { code, message, ...(data && { data }) } };
}

// library: the guides one address offers (index), how it introduces itself (info
// and instructions), and store: async (name) => string|null, a guide's full text.
export async function handleMessage(msg, library) {
  if (!msg || msg.jsonrpc !== "2.0") return err(msg?.id ?? null, -32600, "Invalid Request");
  const { id, method, params } = msg;
  if (id === undefined || id === null) return null; // a notification, which gets no reply

  if (method === "initialize") {
    return ok(id, { protocolVersion: PROTOCOL_VERSION, capabilities: CAPABILITIES, serverInfo: library.info, instructions: library.instructions });
  }
  if (method === "ping") return ok(id, {});
  if (!Object.hasOwn(METHODS, method)) return err(id, -32601, `Method not found: ${method}`);
  try {
    // Every list fits on one page, so no cursor is ever handed out.
    if (method.endsWith("/list") && params?.cursor) throw badParams("unknown cursor");
    return ok(id, await METHODS[method](params, library));
  } catch (e) {
    if (e instanceof RpcError) return err(id, e.code, e.message, e.data);
    console.error(`${method} failed: ${e?.name}`);
    return err(id, -32603, "Internal error");
  }
}
