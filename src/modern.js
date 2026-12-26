// MCP 2026-07-28 and later: no handshake, each request carries its own version
// and client details in _meta. Older apps open with `initialize` and don't come
// through here, so both kinds work at the same address.
// https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning

import { CAPABILITIES, handleMessage, METHODS, PROTOCOL_VERSION as LEGACY_VERSION } from "./mcp.js";
import { SKILLS_EXTENSION } from "./resources.js";

export const MODERN_VERSION = "2026-07-28";
const SUPPORTED = [MODERN_VERSION, LEGACY_VERSION];
// Versions that open with `initialize`. This server treats them all alike.
const EARLIER = ["2025-11-25", LEGACY_VERSION, "2025-03-26", "2024-11-05"];
const META = "io.modelcontextprotocol/";

// How long an app may keep each answer, in milliseconds. Guides change more often
// than the list of tools, and an app must not mix an old entry with a new file.
const MINUTE = 60_000;
const KEEP = {
  "server/discover": 60 * MINUTE,
  "tools/list": 60 * MINUTE,
  "prompts/list": 60 * MINUTE,
  "resources/templates/list": 60 * MINUTE,
  "resources/list": 5 * MINUTE,
  "resources/read": 5 * MINUTE,
  "skills/list": 5 * MINUTE,
  "skills/get": 5 * MINUTE,
};
// The value that must also be in the Mcp-Name header.
const NAMED = { "tools/call": "name", "prompts/get": "name", "resources/read": "uri" };

const versionOf = (msg) => msg?.params?._meta?.[`${META}protocolVersion`];

export function isModern(request, msg) {
  if (Array.isArray(msg) || msg?.method === "initialize") return false;
  const version = versionOf(msg) ?? request.headers.get("mcp-protocol-version");
  return version !== null && !EARLIER.includes(version); // an unknown version is refused there too
}

// Names that aren't plain ASCII arrive as =?base64?...?=
function decodeHeader(value) {
  const encoded = /^=\?base64\?(.*)\?=$/.exec(value ?? "")?.[1];
  if (encoded === undefined) return value;
  try {
    return new TextDecoder().decode(Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0)));
  } catch {
    return null;
  }
}

function headerProblem(request, msg) {
  const expected = [
    ["MCP-Protocol-Version", request.headers.get("mcp-protocol-version"), versionOf(msg)],
    ["Mcp-Method", request.headers.get("mcp-method"), msg.method],
  ];
  if (Object.hasOwn(NAMED, msg.method)) {
    expected.push(["Mcp-Name", decodeHeader(request.headers.get("mcp-name")), msg.params?.[NAMED[msg.method]]]);
  }
  const bad = expected.find(([, header, body]) => header === null || header !== body);
  return bad && `Header mismatch: ${bad[0]} is missing or doesn't match the request body`;
}

// Returns { status, body } for one modern message.
export async function handleModern(request, msg, library) {
  const id = msg.id ?? null;
  const fail = (status, code, message, data) => ({
    status,
    body: { jsonrpc: "2.0", id, error: { code, message, ...(data && { data }) } },
  });

  if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return fail(400, -32600, "Invalid Request");
  if (msg.id === undefined) return { status: 202, body: null };

  const version = versionOf(msg) ?? request.headers.get("mcp-protocol-version");
  if (version !== MODERN_VERSION) {
    return fail(400, -32022, "Unsupported protocol version", { supported: SUPPORTED, requested: version });
  }
  const problem = headerProblem(request, msg);
  if (problem) return fail(400, -32020, problem);
  const capabilities = msg.params._meta[`${META}clientCapabilities`];
  if (capabilities === null || typeof capabilities !== "object") {
    return fail(400, -32602, `Invalid params: _meta needs ${META}clientCapabilities`);
  }

  let reply;
  if (msg.method === "server/discover") {
    const capabilities = { ...CAPABILITIES, extensions: { [SKILLS_EXTENSION]: {} } };
    reply = { jsonrpc: "2.0", id, result: { supportedVersions: SUPPORTED, capabilities, instructions: library.instructions } };
  } else if (Object.hasOwn(METHODS, msg.method)) {
    reply = await handleMessage(msg, library);
  } else {
    return fail(404, -32601, `Method not found: ${msg.method}`);
  }
  if (reply.result) {
    reply.result = {
      resultType: "complete",
      ...reply.result,
      ...(KEEP[msg.method] && { ttlMs: KEEP[msg.method], cacheScope: "public" }),
      _meta: { [`${META}serverInfo`]: library.info },
    };
  }
  return { status: 200, body: reply };
}
