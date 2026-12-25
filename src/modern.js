// MCP 2026-07-28 and later: no handshake, each request carries its own version
// and client details in _meta. Older apps open with `initialize` and don't come
// through here, so both kinds work at the same address.
// https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning

import { handleMessage, INSTRUCTIONS, PROTOCOL_VERSION as LEGACY_VERSION, SERVER_INFO } from "./mcp.js";

export const MODERN_VERSION = "2026-07-28";
const SUPPORTED = [MODERN_VERSION, LEGACY_VERSION];
const META = "io.modelcontextprotocol/";
const CACHE = { ttlMs: 3600000, cacheScope: "public" };
const CACHED = new Set(["server/discover", "tools/list"]);

const versionOf = (msg) => msg?.params?._meta?.[`${META}protocolVersion`];

export function isModern(request, msg) {
  if (Array.isArray(msg) || msg?.method === "initialize") return false;
  const version = versionOf(msg) ?? request.headers.get("mcp-protocol-version");
  return version === MODERN_VERSION || (versionOf(msg) !== undefined && version !== LEGACY_VERSION);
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
  if (msg.method === "tools/call") {
    expected.push(["Mcp-Name", decodeHeader(request.headers.get("mcp-name")), msg.params?.name]);
  }
  const bad = expected.find(([, header, body]) => header === null || header !== body);
  return bad && `Header mismatch: ${bad[0]} is missing or doesn't match the request body`;
}

// Returns { status, body } for one modern message.
export async function handleModern(request, msg, ctx) {
  const id = msg.id ?? null;
  const fail = (status, code, message, data) => ({
    status,
    body: { jsonrpc: "2.0", id, error: { code, message, ...(data && { data }) } },
  });

  if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") return fail(400, -32600, "Invalid Request");
  if (msg.id === undefined) return { status: 202, body: null };

  const problem = headerProblem(request, msg);
  if (problem) return fail(400, -32020, problem);
  if (versionOf(msg) !== MODERN_VERSION) {
    return fail(400, -32022, "Unsupported protocol version", { supported: SUPPORTED, requested: versionOf(msg) });
  }
  const capabilities = msg.params._meta[`${META}clientCapabilities`];
  if (capabilities === null || typeof capabilities !== "object") {
    return fail(400, -32602, `Invalid params: _meta needs ${META}clientCapabilities`);
  }

  let reply;
  if (msg.method === "server/discover") {
    reply = { jsonrpc: "2.0", id, result: { supportedVersions: SUPPORTED, capabilities: { tools: {} }, instructions: INSTRUCTIONS } };
  } else if (msg.method === "tools/list" || msg.method === "tools/call") {
    reply = await handleMessage(msg, ctx);
  } else {
    return fail(404, -32601, `Method not found: ${msg.method}`);
  }
  if (reply.result) {
    reply.result = {
      resultType: "complete",
      ...reply.result,
      ...(CACHED.has(msg.method) && CACHE),
      _meta: { [`${META}serverInfo`]: ctx.info ?? SERVER_INFO },
    };
  }
  return { status: 200, body: reply };
}
