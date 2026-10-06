'use strict';

const dgram = require('dgram');
const { normalizeIp } = require('./telemetry');

/**
 * Standard connectionless UDP service (RFC 768 via the OS dgram socket).
 * Every inbound datagram is recorded; APAD decides whether to echo an ack
 * back (normal / under budget) or just drop it silently (defended - UDP has
 * no handshake to refuse, so "filtering" a flood means not responding).
 */
function startUdpServer({ port, telemetry, defense }) {
  const socket = dgram.createSocket('udp4');

  socket.on('message', (msg, rinfo) => {
    const ip = normalizeIp(rinfo.address);
    const entry = telemetry.udp.record(ip, msg.length);
    const decision = defense.decide('udp', ip, entry);

    if (decision.action === 'filter' || decision.action === 'conn_limit') {
      return; // dropped, no response
    }
    if (decision.action === 'rate_limit' && Math.random() < 0.5) {
      return; // probabilistic throttling under moderate pressure
    }

    const ack = Buffer.from(`ACK ${Date.now()}`);
    socket.send(ack, rinfo.port, rinfo.address);
  });

  socket.on('error', (err) => console.error('[udp] socket error', err.message));
  socket.bind(port, '0.0.0.0', () => console.log(`[udp] listening on :${port}`));
  return socket;
}

module.exports = { startUdpServer };
