import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

// Exercise the same source embedding as production without requiring a prior build.
const html = await readFile(new URL("./widget.html", import.meta.url), "utf8");
const template = await readFile(new URL("./worker.mjs", import.meta.url), "utf8");
const marker = 'const page = /*__WIDGET__*/ "";';
assert.equal(template.split(marker).length, 2);
const js = template.replace(marker, () => `const page = ${JSON.stringify(html)};`);
const { default: worker } = await import(`data:text/javascript;base64,${Buffer.from(js).toString("base64")}`);

const base = "https://terminal.example";
const latest = "2026-07-28";
function post(data, headers = {}) {
  return worker.fetch(new Request(base + "/mcp", {
    method: "POST", headers: { "Content-Type": "application/json", ...headers },
    body: typeof data === "string" ? data : JSON.stringify(data)
  }));
}
function modern(method, params = {}, extraHeaders = {}) {
  const _meta = {
    "io.modelcontextprotocol/protocolVersion": latest,
    "io.modelcontextprotocol/clientInfo": { name: "test", version: "1" },
    "io.modelcontextprotocol/clientCapabilities": {}
  };
  const headers = { "Mcp-Protocol-Version": latest, "Mcp-Method": method };
  if (method === "resources/read") headers["Mcp-Name"] = params.uri;
  if (method === "tools/call") headers["Mcp-Name"] = params.name;
  return post({ jsonrpc: "2.0", id: 0, method, params: { ...params, _meta } },
    { ...headers, ...extraHeaders });
}
async function result(response) {
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.id, 0);
  assert.ok(!data.error);
  return data.result;
}

test("discovery, tool call and resource read locate the widget served at the site root", async () => {
  const discovery = await result(await modern("server/discover"));
  assert.ok(discovery.supportedVersions.includes(latest));
  assert.deepEqual(discovery.capabilities, { resources: {}, tools: {} });
  const { tools: [tool] } = await result(await modern("tools/list"));
  assert.equal(tool.name, "open_rex_terminal");
  const call = await result(await modern("tools/call", { name: tool.name, arguments: {} }));
  assert.equal(call.isError, false);
  assert.equal(call.content[0].type, "text");
  const uri = tool._meta.ui.resourceUri;
  assert.equal(call._meta.ui.resourceUri, uri);
  const listed = await result(await modern("resources/list"));
  assert.equal(listed.resources[0].uri, uri);
  const read = await result(await modern("resources/read", { uri }));
  assert.equal(read.contents[0].mimeType, "text/html;profile=mcp-app");
  assert.equal(read.contents[0].text, html);
  const home = await worker.fetch(new Request(base));
  assert.equal(await home.text(), html);
  assert.equal(home.headers.get("X-Frame-Options"), "DENY");
  assert.match(home.headers.get("Content-Security-Policy"), /frame-ancestors 'none'/);
  assert.equal(home.headers.get("X-Content-Type-Options"), "nosniff");
});

test("legacy clients can initialize and notify without acquiring a session", async () => {
  for (const protocolVersion of ["2025-11-25", "2025-06-18", "2025-03-26"]) {
    const response = await post({
      jsonrpc: "2.0", id: 0, method: "initialize", params: { protocolVersion }
    });
    assert.equal(response.headers.get("Mcp-Session-Id"), null);
    assert.equal((await result(response)).protocolVersion, protocolVersion);
  }
  const response = await post({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(response.status, 202);
  assert.equal(await response.text(), "");
});

test("tool arguments and unknown resources return explicit errors", async () => {
  const unknown = await modern("tools/call", { name: "unknown" });
  assert.equal((await unknown.json()).error.code, -32602);
  const wrong = await result(await modern("tools/call", {
    name: "open_rex_terminal", arguments: { text: "unrequested" }
  }));
  assert.equal(wrong.isError, true);
  const missing = await modern("resources/read", { uri: "ui://rex/unknown" });
  assert.equal((await missing.json()).error.code, -32002);
});

test("protocol errors reject mismatched headers and bad payloads", async () => {
  const wrong = await modern("tools/list", {}, { "Mcp-Method": "tools/call" });
  assert.equal(wrong.status, 400);
  assert.equal((await wrong.json()).error.code, -32020);
  const version = await modern("tools/list", {}, { "Mcp-Protocol-Version": "2099-01-01" });
  assert.equal((await version.json()).error.code, -32022);
  const missingMethod = await modern("nonexistent");
  assert.equal(missingMethod.status, 404);
  assert.equal((await missingMethod.json()).error.code, -32601);
  const parse = await post("{");
  assert.equal((await parse.json()).error.code, -32700);
  const invalid = await post([]);
  assert.equal((await invalid.json()).error.code, -32600);
});

test("host routes and cross-origin requests are bounded", async () => {
  const foreign = await post({ jsonrpc: "2.0", id: 0, method: "tools/list" },
    { Origin: "https://another-site.example" });
  assert.equal(foreign.status, 403);
  assert.equal((await worker.fetch(new Request(base + "/mcp"))).status, 405);
  assert.equal((await worker.fetch(new Request(base + "/unknown"))).status, 404);
  const head = await worker.fetch(new Request(base, { method: "HEAD" }));
  assert.equal(await head.text(), "");
});
