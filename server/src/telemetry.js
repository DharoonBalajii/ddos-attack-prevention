'use strict';

const os = require('os');
const { RateCounter } = require('./rateCounter');

const PROTOCOLS = ['tcp', 'udp', 'http', 'https', 'icmp'];

function normalizeIp(ip) {
  if (!ip) return 'unknown';
  if (ip === '::1') return '127.0.0.1';
  if (ip.startsWith('::ffff:')) return ip.slice(7);
  return ip;
}

/** Per-protocol telemetry: global rate counters + per-source-IP breakdown. */
class ProtocolTelemetry {
  constructor(name) {
    this.name = name;
    this.global = new RateCounter({ windowMs: 8000, bucketMs: 100 });
    this.errors = new RateCounter({ windowMs: 8000, bucketMs: 200 });
    this.latencies = []; // ring buffer of recent latency samples (ms)
    this.activeConnections = 0;
    this.failedConnections = 0;
    this.byIp = new Map(); // ip -> { rc, connections, blockedUntil, level, violations, firstSeen, lastSeen }
  }

  _ipEntry(ip) {
    let e = this.byIp.get(ip);
    if (!e) {
      e = {
        rc: new RateCounter({ windowMs: 4000, bucketMs: 100 }),
        connections: 0,
        blockedUntil: 0,
        level: 0,
        violations: 0,
        firstSeen: Date.now(),
        lastSeen: Date.now(),
      };
      this.byIp.set(ip, e);
    }
    return e;
  }

  record(ip, bytes = 0) {
    ip = normalizeIp(ip);
    this.global.record(bytes);
    const e = this._ipEntry(ip);
    e.rc.record(bytes);
    e.lastSeen = Date.now();
    return e;
  }

  recordLatency(ms) {
    this.latencies.push(ms);
    if (this.latencies.length > 100) this.latencies.shift();
  }

  recordError() {
    this.errors.record();
  }

  avgLatency() {
    if (!this.latencies.length) return 0;
    return this.latencies.reduce((a, b) => a + b, 0) / this.latencies.length;
  }

  p95Latency() {
    if (!this.latencies.length) return 0;
    const sorted = [...this.latencies].sort((a, b) => a - b);
    return sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
  }

  topIps(limit = 5) {
    return [...this.byIp.entries()]
      .map(([ip, e]) => ({ ip, rate: e.rc.rate(2000).eventsPerSec, connections: e.connections, level: e.level }))
      .sort((a, b) => b.rate - a.rate)
      .slice(0, limit);
  }

  /** Drop IP entries that have been silent for a while, so memory doesn't grow forever. */
  sweep(idleMs = 60000) {
    const now = Date.now();
    for (const [ip, e] of this.byIp) {
      if (now - e.lastSeen > idleMs && e.connections <= 0) this.byIp.delete(ip);
    }
  }

  snapshot() {
    const g = this.global.rate(1000);
    return {
      eventsPerSec: round2(g.eventsPerSec),
      bytesPerSec: round2(g.bytesPerSec),
      errorsPerSec: round2(this.errors.rate(2000).eventsPerSec),
      activeConnections: this.activeConnections,
      failedConnections: this.failedConnections,
      avgLatencyMs: round2(this.avgLatency()),
      p95LatencyMs: round2(this.p95Latency()),
      totalEvents: this.global.total,
      totalBytes: this.global.totalBytes,
      topIps: this.topIps(),
      trackedIps: this.byIp.size,
    };
  }
}

class IcmpTelemetry {
  constructor() {
    this.samples = []; // { rttMs, ts }
    this.sent = 0;
    this.lost = 0;
  }
  record(rttMs) {
    this.sent++;
    if (rttMs == null) {
      this.lost++;
    } else {
      this.samples.push(rttMs);
      if (this.samples.length > 30) this.samples.shift();
    }
  }
  jitter() {
    if (this.samples.length < 2) return 0;
    let sum = 0;
    for (let i = 1; i < this.samples.length; i++) sum += Math.abs(this.samples[i] - this.samples[i - 1]);
    return sum / (this.samples.length - 1);
  }
  snapshot() {
    const rtt = this.samples.length ? this.samples[this.samples.length - 1] : null;
    const avg = this.samples.length ? this.samples.reduce((a, b) => a + b, 0) / this.samples.length : 0;
    return {
      rttMs: rtt == null ? null : round2(rtt),
      avgRttMs: round2(avg),
      jitterMs: round2(this.jitter()),
      packetLossPct: this.sent ? round2((this.lost / this.sent) * 100) : 0,
      sent: this.sent,
      lost: this.lost,
    };
  }
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

class TelemetryStore {
  constructor() {
    this.tcp = new ProtocolTelemetry('tcp');
    this.udp = new ProtocolTelemetry('udp');
    this.http = new ProtocolTelemetry('http');
    this.https = new ProtocolTelemetry('https');
    this.icmp = new IcmpTelemetry();
    this.startedAt = Date.now();
    this._sweepTimer = setInterval(() => {
      this.tcp.sweep();
      this.udp.sweep();
      this.http.sweep();
      this.https.sweep();
    }, 15000);
    if (this._sweepTimer.unref) this._sweepTimer.unref();
  }

  systemSnapshot() {
    const load = os.loadavg();
    const total = os.totalmem();
    const free = os.freemem();
    return {
      uptimeSec: Math.floor((Date.now() - this.startedAt) / 1000),
      cpuLoad1m: round2(load[0]),
      cpuCount: os.cpus().length,
      memUsedPct: round2(((total - free) / total) * 100),
      memUsedMB: round2((total - free) / 1024 / 1024),
    };
  }

  /** IPv4 is a derived view: it underlies every protocol, so its telemetry is the sum of the others. */
  ipv4Snapshot() {
    const parts = [this.tcp, this.udp, this.http, this.https].map((p) => p.global.rate(1000));
    const eventsPerSec = parts.reduce((a, b) => a + b.eventsPerSec, 0);
    const bytesPerSec = parts.reduce((a, b) => a + b.bytesPerSec, 0);
    const allIps = new Set();
    for (const p of [this.tcp, this.udp, this.http, this.https]) for (const ip of p.byIp.keys()) allIps.add(ip);
    return {
      eventsPerSec: round2(eventsPerSec),
      bytesPerSec: round2(bytesPerSec),
      distinctSources: allIps.size,
    };
  }

  snapshot() {
    return {
      tcp: this.tcp.snapshot(),
      udp: this.udp.snapshot(),
      http: this.http.snapshot(),
      https: this.https.snapshot(),
      icmp: this.icmp.snapshot(),
      ipv4: this.ipv4Snapshot(),
      system: this.systemSnapshot(),
    };
  }
}

module.exports = { TelemetryStore, ProtocolTelemetry, IcmpTelemetry, PROTOCOLS, normalizeIp };
