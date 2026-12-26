import index from "./skills-index.json" with { type: "json" };
import { A2A_PATH, handleA2A } from "./a2a.js";
import { agentSearch, searchFrontMatter, SEARCH_PATH } from "./agent-search.js";
import { DEFENSE, DEFENSE_PATH } from "./defense.js";
import { DISCOVERY, HOME_LINKS } from "./discovery.js";
import { FULL_NOTE, handleMessage, instructionsFor, SERVER_INFO, SOURCE } from "./mcp.js";
import { handleModern, isModern } from "./modern.js";
import { relatedSkills, searchSkills } from "./router.js";

const JSON_HEADERS = { "content-type": "application/json" };
const MAX_BATCH = 10;

// address -> what it offers
const LIBRARIES = {
  "/mcp": { index, info: SERVER_INFO, instructions: instructionsFor(index.total, FULL_NOTE) },
  [DEFENSE_PATH]: DEFENSE,
};

// Prepare the search data while the Worker starts, not during a visitor's request.
for (const library of Object.values(LIBRARIES)) {
  searchSkills(library.index, "warm up");
  relatedSkills(library.index, library.index.skills[0].name);
}

const badRequest = (code, message) =>
  new Response(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code, message } }), {
    status: 400,
    headers: { ...JSON_HEADERS, ...cors() },
  });

function cors(extra = {}) {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, QUERY, OPTIONS",
    "access-control-allow-headers": "content-type, authorization, mcp-protocol-version, mcp-method, mcp-name, a2a-version",
    ...extra,
  };
}

function authed(request, env) {
  if (!env || !env.API_TOKEN) return true;
  const h = request.headers.get("authorization") || "";
  return h === `Bearer ${env.API_TOKEN}`;
}

function makeStore(env) {
  return async (name) => {
    if (!env || !env.ASSETS) return null;
    const res = await env.ASSETS.fetch(
      new Request(`https://assets.local/skills/${encodeURIComponent(name)}/SKILL.md`)
    );
    return res && res.ok ? await res.text() : null;
  };
}

// The homepage: HTML for browsers, Markdown for agents that ask for it.
async function homepage(request, env) {
  const markdown = (request.headers.get("accept") || "").includes("text/markdown");
  const url = new URL(markdown ? "/llms.txt" : "/", request.url);
  const asset = await env.ASSETS.fetch(new Request(url, request));
  const body = markdown && request.method === "GET" && asset.ok ? searchFrontMatter() + (await asset.text()) : asset.body;
  const res = new Response(body, asset);
  if (markdown) {
    // The added front matter makes the stored file's length and ETag wrong.
    res.headers.delete("content-length");
    res.headers.delete("etag");
  }
  res.headers.set("link", HOME_LINKS);
  res.headers.set("vary", "accept");
  if (markdown) res.headers.set("content-type", "text/markdown; charset=utf-8");
  return res;
}

async function notFound(request, env) {
  const wantsHtml = (request.headers.get("accept") || "").includes("text/html");
  if (wantsHtml && env?.ASSETS) {
    const asset = await env.ASSETS.fetch(new Request(new URL("/404", request.url)));
    if (asset.ok) return new Response(asset.body, { status: 404, headers: asset.headers });
  }
  return new Response("Not found", { status: 404, headers: cors() });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors() });
    }
    if (url.pathname === "/" && (request.method === "GET" || request.method === "HEAD")) {
      return homepage(request, env);
    }
    if (Object.hasOwn(DISCOVERY, url.pathname)) {
      const [type, body] = DISCOVERY[url.pathname];
      return new Response(JSON.stringify(body, null, 2), {
        headers: cors({ "content-type": type, "cache-control": "public, max-age=3600" }),
      });
    }
    if (url.pathname === SEARCH_PATH) return agentSearch(request, cors());
    if (url.pathname === "/health") {
      return new Response(
        JSON.stringify({ server: SERVER_INFO, skills: index.total, endpoint: "/mcp", source: { ...SOURCE, licenseText: "/LICENSE.txt" } }),
        { headers: { ...JSON_HEADERS, ...cors() } }
      );
    }
    if (Object.hasOwn(LIBRARIES, url.pathname) || url.pathname === A2A_PATH) {
      if (!authed(request, env)) {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { ...JSON_HEADERS, ...cors() },
        });
      }
      if (request.method !== "POST") {
        return new Response(null, { status: 405, headers: cors({ allow: "POST" }) });
      }
      let payload;
      try {
        payload = await request.json();
      } catch {
        return badRequest(-32700, "Parse error");
      }
      if (payload === null || typeof payload !== "object") return badRequest(-32600, "Invalid Request");
      if (Array.isArray(payload) && (payload.length === 0 || payload.length > MAX_BATCH)) {
        return badRequest(-32600, `Invalid Request: send 1 to ${MAX_BATCH} messages at a time`);
      }
      if (url.pathname === A2A_PATH) {
        return new Response(JSON.stringify(await handleA2A(request, payload, makeStore(env))), {
          headers: { ...JSON_HEADERS, ...cors() },
        });
      }
      const library = { ...LIBRARIES[url.pathname], store: makeStore(env) };
      if (isModern(request, payload)) {
        const { status, body } = await handleModern(request, payload, library);
        return new Response(body && JSON.stringify(body), { status, headers: { ...JSON_HEADERS, ...cors() } });
      }
      if (Array.isArray(payload)) {
        const out = [];
        for (const m of payload) {
          const r = await handleMessage(m, library);
          if (r) out.push(r);
        }
        return new Response(out.length ? JSON.stringify(out) : null, {
          status: out.length ? 200 : 202,
          headers: { ...JSON_HEADERS, ...cors() },
        });
      }
      const reply = await handleMessage(payload, library);
      return new Response(reply ? JSON.stringify(reply) : null, {
        status: reply ? 200 : 202,
        headers: { ...JSON_HEADERS, ...cors() },
      });
    }
    return notFound(request, env);
  },
};
