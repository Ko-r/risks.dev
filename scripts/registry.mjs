// Lists this server in the official MCP Registry.
//
//   node scripts/registry.mjs setup     create the signing key and ownership file (once)
//   node scripts/registry.mjs check     validate server.json without publishing
//   node scripts/registry.mjs publish   sign in with the key and publish server.json
//
// The private key stays outside this project, in ~/.mcp-registry/. Never commit
// or share it. If it is lost, delete public/.well-known/mcp-registry-auth, run
// setup again and deploy.

import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { SERVER_INFO } from "../src/mcp.js";

const DOMAIN = "risks.dev";
const REGISTRY = "https://registry.modelcontextprotocol.io/v0.1";
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const KEY_FILE = join(homedir(), ".mcp-registry", `${DOMAIN}.pem`);
const PROOF_FILE = join(ROOT, "public", ".well-known", "mcp-registry-auth");

const proofFor = (privateKey) => {
  const raw = createPublicKey(privateKey).export({ type: "spki", format: "der" }).subarray(-32);
  return `v=MCPv1; k=ed25519; p=${raw.toString("base64")}\n`;
};

const loadKey = () => createPrivateKey(readFileSync(KEY_FILE));

function loadListing() {
  const listing = JSON.parse(readFileSync(join(ROOT, "server.json"), "utf8"));
  if (listing.version !== SERVER_INFO.version) {
    throw new Error(`server.json is ${listing.version} but the server is ${SERVER_INFO.version}`);
  }
  return listing;
}

async function post(path, body, token) {
  const res = await fetch(REGISTRY + path, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token && { authorization: `Bearer ${token}` }) },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${path} returned ${res.status}: ${text}`);
  return JSON.parse(text);
}

async function check() {
  const result = await post("/validate", loadListing());
  if (!result.valid) throw new Error(`server.json is not valid: ${JSON.stringify(result, null, 2)}`);
  console.log("server.json is valid");
}

const commands = {
  setup() {
    if (!existsSync(KEY_FILE)) {
      mkdirSync(dirname(KEY_FILE), { recursive: true });
      const { privateKey } = generateKeyPairSync("ed25519");
      writeFileSync(KEY_FILE, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
    }
    writeFileSync(PROOF_FILE, proofFor(loadKey()));
    console.log(`Key: ${KEY_FILE}\nOwnership file: ${PROOF_FILE}`);
  },

  check,

  async publish() {
    await check();
    const key = loadKey();
    const live = await (await fetch(`https://${DOMAIN}/.well-known/mcp-registry-auth`)).text();
    if (live.trim() !== proofFor(key).trim()) throw new Error("The live ownership file doesn't match this key. Deploy first.");

    const timestamp = new Date().toISOString().replace(/\.\d+Z$/, "Z");
    const { registry_token } = await post("/auth/http", {
      domain: DOMAIN,
      timestamp,
      signed_timestamp: sign(null, Buffer.from(timestamp), key).toString("hex"),
    });
    const { server } = await post("/publish", loadListing(), registry_token);
    console.log(`Published ${server.name} ${server.version}`);
  },
};

const command = commands[process.argv[2]];
if (!command) {
  console.error("Usage: node scripts/registry.mjs setup | check | publish");
  process.exit(1);
}
await command();
