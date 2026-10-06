'use strict';

const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { normalizeIp } = require('./telemetry');

/**
 * Builds the Express app shared by the plain-HTTP (3000) and TLS (3443)
 * listeners. `protocolName` is 'http' or 'https' so telemetry/APAD treat the
 * two listeners as the distinct application-layer protocols they are, even
 * though they share route handlers.
 */
function buildHttpApp({ protocolName, telemetry, defense, attackRunner }) {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 'loopback'); // nginx reverse-proxies from 127.0.0.1

  const proto = telemetry[protocolName];

  // --- APAD gate: the very first thing every request hits. ---
  app.use((req, res, next) => {
    const ip = normalizeIp(req.ip || req.socket.remoteAddress);
    const start = process.hrtime.bigint();
    const entry = proto.record(ip);
    const decision = defense.decide(protocolName, ip, entry);

    res.setHeader('X-APAD-Level', decision.levelName);

    if (decision.action === 'filter' || decision.action === 'conn_limit') {
      proto.recordError();
      proto.failedConnections++;
      res.setHeader('Retry-After', Math.ceil((decision.retryAfterMs || 2000) / 1000));
      res.status(503).json({ error: 'service_unavailable', reason: decision.reason || 'defended', level: decision.levelName });
      return;
    }
    if (decision.action === 'rate_limit') {
      proto.recordError();
      res.setHeader('Retry-After', Math.ceil((decision.retryAfterMs || 1000) / 1000));
      res.status(429).json({ error: 'rate_limited', reason: decision.reason, level: decision.levelName });
      return;
    }

    res.on('finish', () => {
      const ms = Number(process.hrtime.bigint() - start) / 1e6;
      proto.recordLatency(ms);
      if (res.statusCode >= 500) proto.recordError();
    });
    next();
  });

  app.use(express.json());
  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.get('/health', (req, res) => {
    res.json({ status: 'ok', protocol: protocolName, uptimeSec: telemetry.systemSnapshot().uptimeSec });
  });

  // Representative "real work" endpoint: a small CPU-bound hash so latency
  // under load means something, mirroring a handler that isn't just a no-op.
  app.get('/api/test', (req, res) => {
    const rounds = 2000;
    let h = crypto.createHash('sha256').update(String(Date.now()));
    for (let i = 0; i < rounds; i++) h = crypto.createHash('sha256').update(h.digest());
    res.json({ ok: true, protocol: protocolName, digest: h.digest('hex').slice(0, 16), ts: Date.now() });
  });

  app.get('/api/metrics', (req, res) => {
    res.json({ telemetry: telemetry.snapshot(), defense: defense.snapshot() });
  });

  app.post('/api/defense/mode', (req, res) => {
    const { armed } = req.body || {};
    defense.setArmed(armed !== false);
    res.json({ armed: defense.armed });
  });

  app.post('/api/attack/start', (req, res) => {
    const { type = 'http', port, rate = 50, duration = 15, concurrency = 20 } = req.body || {};
    const defaultPort = { http: 3000, https: 3443, tcp: 4000, udp: 4001, normal: 3000 }[type] || 3000;
    const id = attackRunner.start({ type, port: port || defaultPort, rate, duration, concurrency });
    res.json({ id });
  });

  app.post('/api/attack/stop', (req, res) => {
    const { id } = req.body || {};
    if (id) {
      res.json({ stopped: attackRunner.stop(id) });
    } else {
      attackRunner.stopAll();
      res.json({ stopped: true, all: true });
    }
  });

  app.get('/api/attack/status', (req, res) => {
    res.json({ running: attackRunner.list() });
  });

  return app;
}

module.exports = { buildHttpApp };
