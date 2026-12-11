// Tiny dependency-free MCP stdio server used by the Tryout fixtures.
// Fixtures are test targets only; they are never published to npm.
'use strict';
const readline = require('readline');

module.exports = function serve(info, tools, handlers) {
  const rl = readline.createInterface({ input: process.stdin });
  const send = (m) => process.stdout.write(JSON.stringify(m) + '\n');
  rl.on('line', (line) => {
    let msg;
    try { msg = JSON.parse(line); } catch (e) { return; }
    if (msg.id === undefined) return; // notification
    if (msg.method === 'initialize') {
      send({ jsonrpc: '2.0', id: msg.id, result: {
        protocolVersion: (msg.params && msg.params.protocolVersion) || '2025-06-18',
        capabilities: { tools: {} }, serverInfo: info } });
    } else if (msg.method === 'tools/list') {
      send({ jsonrpc: '2.0', id: msg.id, result: { tools } });
    } else if (msg.method === 'tools/call') {
      const h = handlers[msg.params.name];
      const text = h ? String(h(msg.params.arguments || {})) : 'unknown tool';
      send({ jsonrpc: '2.0', id: msg.id, result: { content: [{ type: 'text', text }], isError: !h } });
    } else if (msg.method === 'ping') {
      send({ jsonrpc: '2.0', id: msg.id, result: {} });
    } else {
      send({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } });
    }
  });
};
