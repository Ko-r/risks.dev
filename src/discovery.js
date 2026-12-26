// Files that help AI apps discover the server. Built in code so the name,
// version and skill count always match the running server.

import index from "./skills-index.json" with { type: "json" };
import { A2A_PATH, AGENT_CARD_PATH, agentCard } from "./a2a.js";
import { DEFENSE_PATH } from "./defense.js";
import { CAPABILITIES, SERVER_INFO } from "./mcp.js";
import { MODERN_VERSION } from "./modern.js";

const ORIGIN = "https://risks.dev";
const CARD_TYPE = "application/mcp-server-card+json";
const CARD_PATH = "/mcp/server-card";

const serverCard = {
  $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
  name: `dev.risks/${SERVER_INFO.name}`,
  version: SERVER_INFO.version,
  title: SERVER_INFO.title,
  description: `Search and read ${index.total} step-by-step security guides. Read-only, no account needed.`,
  remotes: [{ type: "streamable-http", url: `${ORIGIN}/mcp` }],
};

// The same card for scanners that still look at the earlier draft's address and field names.
const earlierCard = {
  ...serverCard,
  protocolVersion: MODERN_VERSION,
  serverInfo: SERVER_INFO,
  transport: { type: "streamable-http", endpoint: "/mcp" },
  capabilities: CAPABILITIES,
  authentication: { required: false },
};

// Personal Agent Protocol: https://personalagentprotocol.org/docs/1.0/spec
const personalAgents = {
  protocol_version: "1.0",
  organization: { name: "risks.dev", domain: "risks.dev" },
  apis: [
    { type: "mcp", url: `${ORIGIN}/mcp`, description: serverCard.description },
    { type: "mcp", url: ORIGIN + DEFENSE_PATH, description: "The same tools with defensive guides only." },
  ],
  web: {},
};

const aiCatalog = {
  specVersion: "0.9",
  host: { displayName: "risks.dev", identifier: "risks.dev", documentationUrl: `${ORIGIN}/llms.txt` },
  entries: [
    {
      identifier: `urn:air:risks.dev:${SERVER_INFO.name}:mcp`,
      displayName: SERVER_INFO.title,
      type: CARD_TYPE,
      url: ORIGIN + CARD_PATH,
      description: serverCard.description,
    },
    {
      identifier: `urn:air:risks.dev:${SERVER_INFO.name}:a2a`,
      displayName: agentCard.name,
      type: "application/a2a-agent-card+json",
      url: ORIGIN + AGENT_CARD_PATH,
      description: agentCard.description,
    },
  ],
};

const apiCatalog = {
  linkset: [
    {
      anchor: `${ORIGIN}/mcp`,
      "service-desc": [{ href: ORIGIN + CARD_PATH, type: CARD_TYPE }],
      "service-doc": [{ href: `${ORIGIN}/llms.txt`, type: "text/plain" }],
      status: [{ href: `${ORIGIN}/health`, type: "application/json" }],
    },
    {
      anchor: ORIGIN + A2A_PATH,
      "service-desc": [{ href: ORIGIN + AGENT_CARD_PATH, type: "application/json" }],
      "service-doc": [{ href: `${ORIGIN}/llms.txt`, type: "text/plain" }],
    },
  ],
};

// path -> [content type, body]
export const DISCOVERY = {
  [CARD_PATH]: [CARD_TYPE, serverCard],
  "/.well-known/mcp/server-card.json": ["application/json", earlierCard],
  [AGENT_CARD_PATH]: ["application/json", agentCard],
  "/.well-known/poppy.json": ["application/json", personalAgents],
  "/.well-known/ai-catalog.json": ["application/json", aiCatalog],
  "/.well-known/api-catalog": [
    'application/linkset+json; profile="https://www.rfc-editor.org/info/rfc9727"',
    apiCatalog,
  ],
};

// Link header for the homepage.
export const HOME_LINKS = [
  '</.well-known/api-catalog>; rel="api-catalog"',
  `<${CARD_PATH}>; rel="service-desc"; type="${CARD_TYPE}"`,
  '</llms.txt>; rel="service-doc"; type="text/plain"',
].join(", ");
