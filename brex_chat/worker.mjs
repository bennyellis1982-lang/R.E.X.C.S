const page = /*__WIDGET__*/ "";
const resourceUri = "ui://rex/terminal-v1.html";
const mimeType = "text/html;profile=mcp-app";
const versions = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];
const serverInfo = { name: "rex-chat-terminal", version: "1.0.0" };
const capabilities = { tools: {}, resources: {} };
const cache = { ttlMs: 0, cacheScope: "private" };
const widget = { ui: { resourceUri }, "openai/outputTemplate": resourceUri };

const tool = {
  name: "open_rex_terminal",
  title: "Open REX Terminal",
  description: "Open the interactive REX Terminal in this conversation so the user can prepare and return a result.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false },
  annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  _meta: widget
};
const resource = { name: "REX Terminal", uri: resourceUri, mimeType };

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function rpcError(id, code, message, status = 200, data) {
  return Response.json({ jsonrpc: "2.0", id, error: { code, message, data } }, { status });
}

function toolText(text, isError = false) {
  return { content: [{ type: "text", text }], isError };
}

async function handleRpc(request) {
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin && origin !== "https://chatgpt.com") {
    return new Response("Origin denied", { status: 403 });
  }
  if (request.method !== "POST") {
    return new Response(null, { status: 405, headers: { Allow: "POST" } });
  }
  let message;
  try {
    message = await request.json();
  } catch {
    return rpcError(null, -32700, "Invalid JSON", 400);
  }
  if (!object(message) || message.jsonrpc !== "2.0" || typeof message.method !== "string") {
    return rpcError(null, -32600, "Expected one JSON-RPC request or notification", 400);
  }
  const { id, method, params = {} } = message;
  if (id !== undefined && typeof id !== "string" && !Number.isSafeInteger(id)) {
    return rpcError(null, -32600, "Invalid request identifier", 400);
  }
  if (!object(params)) return rpcError(id ?? null, -32602, "Expected an object for params", 400);

  const headerVersion = request.headers.get("Mcp-Protocol-Version");
  const bodyVersion = params._meta?.["io.modelcontextprotocol/protocolVersion"];
  const version = headerVersion ?? bodyVersion;
  if (version != null && !versions.includes(version)) {
    return rpcError(id ?? null, -32022, "Unsupported protocol version", 400, {
      supported: versions, requested: version
    });
  }
  if (headerVersion && bodyVersion && headerVersion !== bodyVersion) {
    return rpcError(id ?? null, -32020, "MCP protocol versions disagree", 400);
  }
  if (version === versions[0]) {
    const headers = request.headers;
    const name = method === "resources/read" ? params.uri : method === "tools/call" ? params.name : undefined;
    if (!bodyVersion || !headerVersion || headers.get("Mcp-Method") !== method ||
        (typeof name === "string" && headers.get("Mcp-Name") !== name)) {
      return rpcError(id ?? null, -32020, "MCP routing headers must match the request body", 400);
    }
  }

  // Stateless clients may send legacy initialization or cancellation notifications.
  if (id === undefined) return new Response(null, { status: 202 });
  const complete = (result) => Response.json({
    jsonrpc: "2.0", id, result: { resultType: "complete", ...result }
  });
  switch (method) {
    case "server/discover":
      return complete({
        supportedVersions: versions, capabilities, ...cache,
        _meta: { "io.modelcontextprotocol/serverInfo": serverInfo }
      });
    case "initialize": {
      if (typeof params.protocolVersion !== "string") {
        return rpcError(id, -32602, "Expected protocolVersion");
      }
      const supportedLegacy = versions.slice(1);
      const protocolVersion = supportedLegacy.includes(params.protocolVersion)
        ? params.protocolVersion : supportedLegacy[0];
      return complete({ protocolVersion, serverInfo, capabilities });
    }
    case "ping": return complete({});
    case "tools/list": return complete({ tools: [tool], ...cache });
    case "tools/call": {
      if (params.name !== tool.name) return rpcError(id, -32602, "Unknown tool");
      const args = params.arguments === undefined ? {} : params.arguments;
      if (!object(args) || Object.keys(args).length) {
        return complete(toolText("Open REX Terminal takes no arguments.", true));
      }
      return complete({ ...toolText("REX Terminal is ready to open."), _meta: widget });
    }
    case "resources/list": return complete({ resources: [resource], ...cache });
    case "resources/templates/list": return complete({ resourceTemplates: [], ...cache });
    case "resources/read": {
      if (params.uri !== resourceUri) return rpcError(id, -32002, "Unknown resource");
      return complete({ ...cache, contents: [{
        uri: resourceUri, mimeType, text: page,
        _meta: { ui: { prefersBorder: true, csp: { connectDomains: [], resourceDomains: [] } } }
      }] });
    }
    default: return rpcError(id, -32601, "Method not found", 404);
  }
}

export default {
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/mcp") return handleRpc(request);
    if (path !== "/") return new Response("Not found", { status: 404 });
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
    }
    return new Response(request.method === "HEAD" ? null : page, {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": "frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer"
      }
    });
  }
};
