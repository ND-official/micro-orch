import { DurableObject } from "cloudflare:workers";

const TOKEN_RE = /^[a-f0-9]{64}$/;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // 1. Outbound WebSocket connection from the Micro-Orch Go agent.
    if (url.pathname === "/agent/ws") {
      const auth = request.headers.get("Authorization") || "";
      if (!env.TUNNEL_SECRET || auth !== `Bearer ${env.TUNNEL_SECRET}`) {
        return new Response("Unauthorized", { status: 401 });
      }
      if (request.headers.get("Upgrade") !== "websocket") {
        return new Response("Expected WebSocket upgrade", { status: 426 });
      }
      const id = env.LOG_TUNNEL.idFromName("primary");
      return env.LOG_TUNNEL.get(id).fetch(request);
    }

    // 2. Public read-only temporary log link: GET /logs/<64-hex-token>
    if (request.method === "GET" && url.pathname.startsWith("/logs/")) {
      const token = url.pathname.slice("/logs/".length).trim();
      // Pre-validate token format in Worker to protect Durable Object free-tier quota.
      if (!TOKEN_RE.test(token)) {
        return new Response("Invalid or expired log link.", { status: 404 });
      }
      const id = env.LOG_TUNNEL.idFromName("primary");
      return env.LOG_TUNNEL.get(id).fetch(request);
    }

    return new Response("Micro-Orch Log Tunnel Active", { status: 200 });
  },
};

export class LogTunnelDO extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.pending = new Map();
    // Auto-reply to agent "ping" without waking the Durable Object (0 GB-s cost).
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair("ping", "pong")
    );
  }

  async fetch(request) {
    const url = new URL(request.url);

    // Accept hibernatable WebSocket from Go agent.
    if (url.pathname === "/agent/ws") {
      // Close any stale prior agent connection.
      for (const oldWs of this.ctx.getWebSockets("agent")) {
        try {
          oldWs.close(1000, "replaced by new agent connection");
        } catch {}
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server, ["agent"]);
      return new Response(null, { status: 101, webSocket: client });
    }

    // Serve read-only log viewer by querying the connected Go agent.
    if (url.pathname.startsWith("/logs/")) {
      const token = url.pathname.slice("/logs/".length).trim();
      const offset = parseInt(url.searchParams.get("offset") || "-1", 10);
      const limit = parseInt(url.searchParams.get("limit") || "262144", 10);
      const format = url.searchParams.get("format") || "html";

      const agents = this.ctx.getWebSockets("agent");
      if (agents.length === 0) {
        return new Response(
          "Log link expired or Micro-Orch server is currently offline.",
          { status: 503 }
        );
      }

      const reqId = crypto.randomUUID();
      const responsePromise = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pending.delete(reqId);
          reject(new Error("Timed out waiting for Micro-Orch server"));
        }, 12000);
        this.pending.set(reqId, { resolve, reject, timer });
      });

      agents[0].send(
        JSON.stringify({
          type: "fetch_log",
          req_id: reqId,
          token,
          offset: Number.isNaN(offset) ? -1 : offset,
          limit: Number.isNaN(limit) ? 262144 : limit,
        })
      );

      let chunk;
      try {
        chunk = await responsePromise;
      } catch (err) {
        return new Response(err.message, { status: 504 });
      }

      if (!chunk.ok) {
        return new Response(chunk.error || "Link expired or not found.", {
          status: 404,
        });
      }

      if (format === "json") {
        return Response.json(chunk);
      }

      return new Response(renderDarkViewerHTML(token, chunk), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy":
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'none';",
          "Cache-Control": "no-store",
        },
      });
    }

    return new Response("Not Found", { status: 404 });
  }

  async webSocketMessage(ws, message) {
    if (typeof message !== "string") return;
    let parsed;
    try {
      parsed = JSON.parse(message);
    } catch {
      return;
    }
    if (parsed.type === "log_chunk" && parsed.req_id) {
      const waiter = this.pending.get(parsed.req_id);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.pending.delete(parsed.req_id);
        waiter.resolve(parsed);
      }
    }
  }

  async webSocketClose(ws) {
    for (const [reqId, waiter] of this.pending.entries()) {
      clearTimeout(waiter.timer);
      waiter.reject(new Error("Agent disconnected"));
      this.pending.delete(reqId);
    }
  }
}

function escapeHTML(str) {
  return String(str || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function renderDarkViewerHTML(token, chunk) {
  const prevOffset = Math.max(0, chunk.offset - 262144);
  const olderLink = chunk.has_more
    ? `<a class="btn" href="/logs/${escapeHTML(token)}?offset=${prevOffset}&limit=262144">Load Older Chunk</a>`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Micro-Orch — ${escapeHTML(chunk.script_name)}</title>
<style>
  body{margin:0;padding:20px;background:#0d1117;color:#e6edf3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;line-height:1.5}
  header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;border-bottom:1px solid #30363d;padding-bottom:12px;margin-bottom:16px}
  h1{margin:0;font-size:1.1rem}
  .badge{padding:3px 10px;border-radius:12px;background:#21262d;font-size:.82rem}
  .btn{display:inline-block;padding:6px 12px;border-radius:6px;background:#238636;color:#fff;text-decoration:none;font-size:.85rem}
  pre{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;font-size:.88rem}
  .meta{color:#8b949e;font-size:.82rem;margin-bottom:12px}
</style>
</head>
<body>
  <header>
    <h1>${escapeHTML(chunk.script_name)} <span class="badge">${escapeHTML(chunk.status)}</span></h1>
    <div>${olderLink}</div>
  </header>
  ${chunk.summary_md ? `<section><div class="meta">Summary</div><pre>${escapeHTML(chunk.summary_md)}</pre></section>` : ""}
  <section>
    <div class="meta">Log Output (bytes ${chunk.offset}–${chunk.offset + (chunk.content ? chunk.content.length : 0)} of ${chunk.total_bytes})</div>
    <pre>${escapeHTML(chunk.content)}</pre>
  </section>
</body>
</html>`;
}
