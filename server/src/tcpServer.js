'use strict';

const net = require('net');
const { normalizeIp } = require('./telemetry');

/**
 * Minimal standard TCP service (RFC 9293 semantics via the OS network stack -
 * this module doesn't reimplement TCP, it just uses net.createServer, same as
 * the paper's "implementation using standard networking facilities" approach).
 *
 * On accept: record the connection, ask APAD whether this source is still
 * within budget, and either greet-then-idle-close (normal) or destroy the
 * socket immediately (defended). This gives the dashboard real active
 * connection counts, a connection rate, and failed/rejected counts.
 */
function startTcpServer({ port, telemetry, defense, idleMs = 4000 }) {
  const server = net.createServer((socket) => {
    const ip = normalizeIp(socket.remoteAddress);
    const entry = telemetry.tcp.record(ip);

    if (!defense.allowConnection(ip, entry)) {
      telemetry.tcp.failedConnections++;
      socket.destroy();
      return;
    }

    const decision = defense.decide('tcp', ip, entry);
    if (decision.action === 'filter' || decision.action === 'conn_limit') {
      telemetry.tcp.failedConnections++;
      socket.destroy();
      return;
    }

    entry.connections++;
    telemetry.tcp.activeConnections++;
    const connectedAt = Date.now();

    socket.setTimeout(idleMs);
    socket.write(`DDOS-LAB-TCP/1.0 OK ${new Date().toISOString()}\n`);

    socket.on('data', (chunk) => {
      if (chunk.toString('utf8').trim() === 'PING') socket.write('PONG\n');
    });

    const cleanup = () => {
      entry.connections = Math.max(0, entry.connections - 1);
      telemetry.tcp.activeConnections = Math.max(0, telemetry.tcp.activeConnections - 1);
      telemetry.tcp.recordLatency(Date.now() - connectedAt);
    };

    socket.on('timeout', () => socket.end());
    socket.on('close', cleanup);
    socket.on('error', cleanup);
  });

  server.on('error', (err) => console.error('[tcp] server error', err.message));
  server.listen(port, '0.0.0.0', () => console.log(`[tcp] listening on :${port}`));
  return server;
}

module.exports = { startTcpServer };
