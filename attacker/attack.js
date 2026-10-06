#!/usr/bin/env node
'use strict';

/**
 * Controlled traffic generator for the local DDoS lab.
 *
 * This is deliberately NOT a general-purpose stress tool: the target is
 * hardcoded to the loopback address and the script refuses to run against
 * anything else. It exists to generate traffic against the lab's own local
 * server (server/src/index.js) so the APAD defense layer has something real
 * to react to.
 *
 * Usage:
 *   node attack.js --type http --rate 150 --duration 20 --concurrency 30
 *   node attack.js --type tcp  --port 4000 --rate 80 --duration 15
 *   node attack.js --type udp  --port 4001 --rate 300 --duration 15
 *   node attack.js --type normal --duration 30
 *
 * Every second a JSON stats line is printed to stdout (consumed by the
 * dashboard's attack runner when launched from the UI); human-readable
 * progress goes to stderr.
 */

const http = require('http');
const net = require('net');
const dgram = require('dgram');

const ALLOWED_TARGETS = new Set(['127.0.0.1', 'localhost', '::1']);

function parseArgs(argv) {
  const out = { type: 'normal', target: '127.0.0.1', port: 3000, rate: 50, duration: 15, concurrency: 20 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const key = a.slice(2);
    const val = argv[i + 1];
    i++;
    if (key === 'type' || key === 'target') out[key] = val;
    else out[key] = Number(val);
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));

if (!ALLOWED_TARGETS.has(args.target)) {
  console.error(`Refusing to run: target "${args.target}" is not a loopback address. This tool only attacks the lab's own local server (127.0.0.1).`);
  process.exit(1);
}

const stats = { sent: 0, ok: 0, failed: 0, totalLatencyMs: 0, bytes: 0 };
let running = true;

function reportLoop() {
  const timer = setInterval(() => {
    const avgLatencyMs = stats.ok ? Math.round((stats.totalLatencyMs / stats.ok) * 100) / 100 : 0;
    process.stdout.write(
      JSON.stringify({
        ts: Date.now(),
        type: args.type,
        sent: stats.sent,
        ok: stats.ok,
        failed: stats.failed,
        avgLatencyMs,
        bytes: stats.bytes,
      }) + '\n'
    );
  }, 1000);
  return timer;
}

// --- HTTP flood: `concurrency` workers, each looping GET /api/test as fast as `rate` allows. ---
function runHttp() {
  const agent = new http.Agent({ keepAlive: true, maxSockets: args.concurrency });
  const perWorkerIntervalMs = Math.max(1, Math.round(1000 / (args.rate / args.concurrency)));

  function fireOne() {
    if (!running) return;
    const start = Date.now();
    stats.sent++;
    const req = http.get({ host: args.target, port: args.port, path: '/api/test', agent, timeout: 3000 }, (res) => {
      res.on('data', () => {});
      res.on('end', () => {
        if (res.statusCode && res.statusCode < 400) stats.ok++;
        else stats.failed++;
        stats.totalLatencyMs += Date.now() - start;
      });
    });
    req.on('error', () => stats.failed++);
    req.on('timeout', () => req.destroy());
  }

  const workers = [];
  for (let w = 0; w < args.concurrency; w++) {
    workers.push(setInterval(fireOne, perWorkerIntervalMs));
  }
  return () => workers.forEach(clearInterval);
}

// --- TCP flood: open connections at `rate`/sec. ---
//
// A plain `connect` callback firing is NOT proof the server accepted the
// client: the OS completes the three-way handshake (and fires `connect`)
// as soon as the kernel's accept queue takes the SYN, before the server's
// own code runs - so a server that accepts then immediately destroys the
// socket (exactly what APAD's CONN_LIMIT/FILTER does) still looks "ok" to
// a client that only waits for `connect`. To report real accept/reject
// counts, wait briefly for either the server's greeting banner (accepted)
// or an abrupt close/error with no data (rejected post-accept).
function runTcp() {
  const intervalMs = Math.max(1, Math.round(1000 / args.rate));
  const timer = setInterval(() => {
    if (!running) return;
    stats.sent++;
    const start = Date.now();
    const sock = net.connect({ host: args.target, port: args.port, timeout: 2000 });
    let settled = false;
    const finish = (accepted) => {
      if (settled) return;
      settled = true;
      if (accepted) {
        stats.ok++;
        stats.totalLatencyMs += Date.now() - start;
      } else {
        stats.failed++;
      }
      sock.destroy();
    };
    sock.once('connect', () => {
      sock.once('data', () => finish(true));
      sock.once('close', () => finish(false));
      setTimeout(() => finish(true), 300); // no rejection observed in time -> treat as accepted
    });
    sock.once('error', () => finish(false));
    sock.once('timeout', () => finish(false));
  }, intervalMs);
  return () => clearInterval(timer);
}

// --- UDP flood: send datagrams at `rate`/sec. ---
function runUdp() {
  const socket = dgram.createSocket('udp4');
  const payload = Buffer.alloc(64, 'x');
  const intervalMs = Math.max(1, Math.round(1000 / args.rate));
  const timer = setInterval(() => {
    if (!running) return;
    stats.sent++;
    stats.bytes += payload.length;
    socket.send(payload, args.port, args.target, (err) => {
      if (err) stats.failed++;
      else stats.ok++;
    });
  }, intervalMs);
  return () => {
    clearInterval(timer);
    socket.close();
  };
}

// --- Normal baseline: light, realistic mixed traffic that should never trip APAD. ---
function runNormal() {
  const httpTimer = setInterval(() => {
    if (!running) return;
    stats.sent++;
    const start = Date.now();
    http.get({ host: args.target, port: 3000, path: '/api/test', timeout: 2000 }, (res) => {
      res.on('data', () => {});
      res.on('end', () => {
        stats.ok++;
        stats.totalLatencyMs += Date.now() - start;
      });
    }).on('error', () => stats.failed++);
  }, 1000);

  const tcpTimer = setInterval(() => {
    if (!running) return;
    const sock = net.connect({ host: args.target, port: 4000, timeout: 1500 }, () => sock.end());
    sock.on('error', () => {});
  }, 3000);

  const udpSocket = dgram.createSocket('udp4');
  const udpTimer = setInterval(() => {
    if (!running) return;
    udpSocket.send(Buffer.from('ping'), 4001, args.target);
  }, 2500);

  return () => {
    clearInterval(httpTimer);
    clearInterval(tcpTimer);
    clearInterval(udpTimer);
    udpSocket.close();
  };
}

const RUNNERS = { http: runHttp, tcp: runTcp, udp: runUdp, normal: runNormal };
const runner = RUNNERS[args.type];
if (!runner) {
  console.error(`Unknown attack type "${args.type}". Use one of: ${Object.keys(RUNNERS).join(', ')}`);
  process.exit(1);
}

console.error(`[attack] type=${args.type} target=${args.target}:${args.port} rate=${args.rate}/s duration=${args.duration}s concurrency=${args.concurrency}`);

const stopRunner = runner();
const stopReporting = reportLoop();

const endTimer = setTimeout(() => {
  running = false;
  stopRunner();
  clearInterval(stopReporting);
  console.error(`[attack] done. sent=${stats.sent} ok=${stats.ok} failed=${stats.failed}`);
  process.exit(0);
}, args.duration * 1000);

process.on('SIGTERM', () => {
  clearTimeout(endTimer);
  running = false;
  stopRunner();
  clearInterval(stopReporting);
  process.exit(0);
});
process.on('SIGINT', () => process.emit('SIGTERM'));
