// WebMCP: offers this site's MCP tools to AI agents working inside the browser.
// Browsers without WebMCP stop at the first check and request nothing more.
// https://webmachinelearning.github.io/webmcp/
(async () => {
  const current = window.toolManager;
  const older = document.modelContext ?? navigator.modelContext;
  if (!current && !older?.registerTool) return;

  let nextId = 1;
  const rpc = async (method, params = {}) => {
    const res = await fetch("/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: nextId++, method, params }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const reply = await res.json();
    if (reply.error) throw new Error(reply.error.message);
    return reply.result;
  };

  const outputSchema = { type: "object", properties: { content: { type: "array" }, isError: { type: "boolean" } }, required: ["content"] };
  const { tools } = await rpc("tools/list");
  for (const { name, title, description, inputSchema, annotations } of tools) {
    const execute = (args) => rpc("tools/call", { name, arguments: args ?? {} });
    const tool = current
      ? { name, title, annotations, naturalLanguageProperties: { description, inputSchema, outputSchema }, execute }
      : { name, title, description, inputSchema, annotations, execute };
    // One refused tool shouldn't stop the others.
    try {
      await (current ?? older).registerTool(tool);
    } catch (e) {
      console.warn(`WebMCP: couldn't register ${name}:`, e);
    }
  }
})().catch((e) => console.warn("WebMCP:", e));
