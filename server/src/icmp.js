'use strict';

const { spawn } = require('child_process');

// macOS ping: `-c 1` one packet, `-t 1` overall timeout of 1s.
const RTT_RE = /time[=<]([\d.]+)\s*ms/;

function pingOnce(target) {
  return new Promise((resolve) => {
    const p = spawn('ping', ['-c', '1', '-t', '1', target]);
    let out = '';
    p.stdout.on('data', (d) => (out += d));
    p.on('close', () => {
      const m = out.match(RTT_RE);
      resolve(m ? parseFloat(m[1]) : null);
    });
    p.on('error', () => resolve(null));
  });
}

/** Periodically pings the local server to give the dashboard real ICMP (RFC 792) telemetry. */
function startIcmpMonitor({ telemetry, target = '127.0.0.1', intervalMs = 2000 }) {
  const timer = setInterval(async () => {
    const rtt = await pingOnce(target);
    telemetry.icmp.record(rtt);
  }, intervalMs);
  if (timer.unref) timer.unref();
  return timer;
}

module.exports = { startIcmpMonitor, pingOnce };
