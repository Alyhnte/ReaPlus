// MCP üzerinden araç çağrısı: handler + outputSchema doğrulaması birlikte koşar.
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { createReaPlusMcpServer } from "../../dist/server.js";

export async function mcpBaglan() {
  const onceki = process.env.REA_TOOLSETS;
  process.env.REA_TOOLSETS = "all";
  const server = createReaPlusMcpServer();
  if (onceki === undefined) delete process.env.REA_TOOLSETS;
  else process.env.REA_TOOLSETS = onceki;
  const [client, serverT] = InMemoryTransport.createLinkedPair();
  const bekleyen = new Map();
  let id = 0;
  client.onmessage = (m) => { if (m.id !== undefined) bekleyen.get(m.id)?.(m); };
  const gonder = (method, params, ms = 60_000) => new Promise((coz, red) => {
    const no = ++id;
    const zaman = setTimeout(() => red(new Error(`${method} yanıtı gelmedi`)), ms);
    bekleyen.set(no, (m) => {
      clearTimeout(zaman);
      bekleyen.delete(no);
      if (m.error) red(new Error(JSON.stringify(m.error)));
      else coz(m.result);
    });
    client.send({ jsonrpc: "2.0", id: no, method, params }).catch(red);
  });
  await server.connect(serverT);
  await client.start();
  await gonder("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "audit-test", version: "0" } });
  await client.send({ jsonrpc: "2.0", method: "notifications/initialized", params: {} });
  // tools/list: istemci tarafındaki gibi outputSchema'lar yayınlanır.
  await gonder("tools/list", {});
  return {
    // Ham MCP sonucu + ayrıştırılmış gövde.
    async cagir(ad, args = {}) {
      const r = await gonder("tools/call", { name: ad, arguments: args });
      const metin = r.content?.[0]?.text ?? "";
      let govde;
      try { govde = JSON.parse(metin); } catch { govde = { metin }; }
      return { isError: r.isError === true, govde, metin };
    },
    async kapat() {
      try { await server.close(); } catch { /* kapalı */ }
      try { await client.close(); } catch { /* kapalı */ }
    },
  };
}
