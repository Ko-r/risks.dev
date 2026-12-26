// A2A (Agent2Agent) 1.0: lets another AI agent ask for guides in plain words.
// It answers straight away with a message and keeps no tasks.
// https://a2a-protocol.org/latest/specification/

import index from "./skills-index.json" with { type: "json" };
import { SERVER_INFO } from "./mcp.js";
import { getSkillMeta, searchSkills } from "./router.js";
import { MAX_QUERY } from "./tools.js";

const ORIGIN = "https://risks.dev";
const A2A_VERSION = "1.0";
export const A2A_PATH = "/a2a";
export const AGENT_CARD_PATH = "/.well-known/agent-card.json";

export const agentCard = {
  name: "risks.dev Security Guides",
  description: `Finds and returns step-by-step security guides from a library of ${index.total}. Read-only, no account needed. It searches the library; it doesn't scan systems or write its own answers.`,
  version: SERVER_INFO.version,
  provider: { organization: "risks.dev", url: ORIGIN },
  documentationUrl: `${ORIGIN}/llms.txt`,
  supportedInterfaces: [{ url: ORIGIN + A2A_PATH, protocolBinding: "JSONRPC", protocolVersion: A2A_VERSION }],
  capabilities: { streaming: false, pushNotifications: false, extendedAgentCard: false },
  defaultInputModes: ["text/plain"],
  defaultOutputModes: ["text/markdown"],
  skills: [
    {
      id: "find-guides",
      name: "Find security guides",
      description: "Describe a security task and get the guides that fit it best.",
      tags: ["security", "search", "guides"],
      examples: ["How do I triage a phishing email?", "T1555"],
    },
    {
      id: "read-guide",
      name: "Read a security guide",
      description: "Send a guide's exact name to get its full text.",
      tags: ["security", "guides"],
      examples: [index.skills[0].name],
    },
  ],
};

async function answer(text, store) {
  if (getSkillMeta(index, text)) return (await store(text)) ?? "That guide's text isn't available right now.";
  const hits = searchSkills(index, text).filter((h) => h.score > 0);
  if (!hits.length) return "No matching guides. Try broader words, a tool name or a MITRE technique ID.";
  const list = hits.map((h) => `- **${h.name}** (${h.subdomain}): ${h.description}`).join("\n");
  return `${hits.length} matching guides. Send a guide's exact name to read it.\n\n${list}`;
}

// Returns the JSON-RPC reply for one A2A request.
export async function handleA2A(request, msg, store) {
  const id = msg?.id ?? null;
  const fail = (code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

  if (msg?.jsonrpc !== "2.0" || typeof msg.method !== "string") return fail(-32600, "Invalid Request");
  const version = request.headers.get("a2a-version");
  if (version && version !== A2A_VERSION) return fail(-32009, `Unsupported A2A version. Use ${A2A_VERSION}.`);

  switch (msg.method) {
    case "SendMessage": {
      const message = msg.params?.message;
      if (!message || !Array.isArray(message.parts)) return fail(-32602, "Invalid params: message.parts is missing");
      if (message.taskId) return fail(-32001, "Task not found. This agent keeps no tasks.");
      const text = message.parts.map((p) => (typeof p?.text === "string" ? p.text : "")).join(" ").trim();
      if (!text) return fail(-32602, "Invalid params: send a text part");
      if (text.length > MAX_QUERY) return fail(-32602, `Invalid params: use ${MAX_QUERY} characters or fewer`);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          message: {
            messageId: crypto.randomUUID(),
            contextId: typeof message.contextId === "string" ? message.contextId : crypto.randomUUID(),
            role: "ROLE_AGENT",
            parts: [{ text: await answer(text, store), mediaType: "text/markdown" }],
          },
        },
      };
    }
    case "GetTask":
    case "CancelTask":
    case "SubscribeToTask":
      return fail(-32001, "Task not found. This agent keeps no tasks.");
    case "SendStreamingMessage":
    case "ListTasks":
    case "GetExtendedAgentCard":
      return fail(-32004, "This agent doesn't support that operation.");
    default:
      return /PushNotification/.test(msg.method)
        ? fail(-32003, "Push notifications aren't supported.")
        : fail(-32601, `Method not found: ${msg.method}`);
  }
}
