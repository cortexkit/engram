// Standalone upstream reproduction: no Rust Worker, Durable Objects, or proxy.
// Run from engram-worker: node tests/unread-body-repro.cjs [--consume]
const { Miniflare, convertV4MiniflareOptions } = require("miniflare");
const http = require("node:http");

async function main() {
  const consume = process.argv.includes("--consume");
  const runtime = new Miniflare(convertV4MiniflareOptions({
    name: "unread-body-repro",
    compatibilityDate: "2026-07-01",
    modules: true,
    script: `export default { async fetch(request) {
      ${consume ? "await request.arrayBuffer();" : ""}
      return new Response("refused", {status: 400});
    }};`,
  }));
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  try {
    const url = await runtime.ready;
    console.log(`consume=${consume} url=${url}`);
    for (let iteration = 0; iteration < 2; iteration++) {
      await new Promise((resolve, reject) => {
        const request = http.request(url, {
          method: "POST", agent, headers: { "Content-Length": "2" },
        }, (response) => {
          console.log(`iteration=${iteration} status=${response.statusCode} reused=${request.reusedSocket}`);
          response.resume();
          response.on("end", resolve);
          response.on("error", reject);
        });
        request.on("socket", (socket) => {
          const report = () => console.log(`iteration=${iteration} socket=${socket.localAddress}:${socket.localPort}->${socket.remoteAddress}:${socket.remotePort}`);
          if (socket.connecting) socket.once("connect", report); else report();
        });
        request.on("error", reject);
        request.end("{}");
      });
    }
  } finally {
    agent.destroy();
    await runtime.dispose();
  }
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
