'use strict';

const EventEmitter = require('events');

/**
 * APAD - Adaptive Protocol-Aware DDoS Defense.
 *
 * This is the project's own control loop, separate from nginx's static
 * limit_req/limit_conn baseline. Every 500ms it looks at each protocol's
 * live global event rate and walks a 4-stage ladder:
 *
 *   0 MONITOR     -> everything allowed, just watching
 *   1 RATE_LIMIT  -> per-source budget tightened to a moderate cap
 *   2 CONN_LIMIT  -> per-source budget tightened further + concurrent
 *                    connection caps (TCP) kick in
 *   3 FILTER      -> sources that are still over-budget get dropped
 *                    outright and quarantined for a few seconds
 *
 * Escalation is immediate (a flood should be reacted to within one tick).
 * De-escalation requires several consecutive calm ticks, so the system
 * doesn't flap open/closed while an attack is tapering off.
 *
 * Within a protocol, the decision is also *per source IP*: a global level
 * raises or lowers the budget every individual source gets, but a
 * well-behaved client sharing the network with an attacker is judged on its
 * own rate, not punished purely for someone else's traffic. That's the
 * "protocol-aware" half of the name - thresholds and the things being
 * enforced (rate vs. concurrent connections vs. filtering) differ per
 * protocol because TCP, UDP and HTTP misbehave in different ways.
 */

const LEVEL_NAMES = ['MONITOR', 'RATE_LIMIT', 'CONN_LIMIT', 'FILTER'];

const THRESHOLDS = {
  http: { global: [25, 80, 200], perIp: [15, 5] },
  https: { global: [20, 70, 180], perIp: [12, 4] },
  tcp: { global: [20, 60, 150], perIp: [10, 3], connCap: [40, 15] },
  udp: { global: [50, 150, 400], perIp: [25, 8] },
};

const REQUIRED_CALM_TICKS = 4; // 4 * 500ms = 2s of sustained calm before stepping down
const FILTER_COOLDOWN_MS = 5000;
const LOG_LIMIT = 300;

class Apad extends EventEmitter {
  constructor(telemetry) {
    super();
    this.telemetry = telemetry;
    this.armed = true;
    this.state = {};
    for (const p of Object.keys(THRESHOLDS)) {
      this.state[p] = { level: 0, calmCount: 0, rate: 0 };
    }
    this.log = [];
  }

  setArmed(armed) {
    this.armed = !!armed;
    this._pushLog({ ts: Date.now(), protocol: '*', kind: 'mode', message: this.armed ? 'APAD armed' : 'APAD disarmed (monitoring only, no enforcement)' });
  }

  _pushLog(entry) {
    this.log.push(entry);
    if (this.log.length > LOG_LIMIT) this.log.shift();
    this.emit('log', entry);
  }

  /** Run one evaluation tick across all enforced protocols. Call ~every 500ms. */
  tick() {
    for (const protocol of Object.keys(THRESHOLDS)) {
      const thr = THRESHOLDS[protocol];
      const rate = this.telemetry[protocol].global.rate(1000).eventsPerSec;
      const s = this.state[protocol];
      s.rate = rate;

      let target = 0;
      if (rate >= thr.global[2]) target = 3;
      else if (rate >= thr.global[1]) target = 2;
      else if (rate >= thr.global[0]) target = 1;

      if (target > s.level) {
        const from = s.level;
        s.level = target;
        s.calmCount = 0;
        this._transition(protocol, from, target, rate, `rate ${rate.toFixed(1)}/s crossed ${LEVEL_NAMES[target]} threshold (${thr.global[target - 1]}/s)`);
      } else if (target < s.level) {
        s.calmCount++;
        if (s.calmCount >= REQUIRED_CALM_TICKS) {
          const from = s.level;
          s.level = s.level - 1; // step down one rung at a time
          s.calmCount = 0;
          this._transition(protocol, from, s.level, rate, `sustained calm (${rate.toFixed(1)}/s) for ${REQUIRED_CALM_TICKS * 0.5}s`);
        }
      } else {
        s.calmCount = 0;
      }
    }
  }

  _transition(protocol, from, to, rate, reason) {
    this.emit('transition', { protocol, from, to, rate, reason });
    this._pushLog({
      ts: Date.now(),
      protocol,
      kind: to > from ? 'escalate' : 'deescalate',
      from: LEVEL_NAMES[from],
      to: LEVEL_NAMES[to],
      message: `${protocol.toUpperCase()}: ${LEVEL_NAMES[from]} -> ${LEVEL_NAMES[to]} (${reason})`,
    });
  }

  _capForLevel(protocol, level) {
    const thr = THRESHOLDS[protocol];
    if (level <= 0) return Infinity;
    if (level === 1) return thr.perIp[0];
    return thr.perIp[1]; // level 2 and 3 share the tight cap; level 3 additionally hard-blocks
  }

  /**
   * Decide what to do with one event (HTTP request, TCP connect, UDP datagram)
   * from `ip`, given that protocol's current ladder level.
   * Returns { action: 'allow'|'rate_limit'|'conn_limit'|'filter', level, levelName }
   */
  decide(protocol, ip, ipEntry) {
    const level = this.state[protocol].level;
    const levelName = LEVEL_NAMES[level];

    if (!this.armed) return { action: 'allow', level, levelName, armed: false };

    const now = Date.now();
    if (ipEntry.blockedUntil > now) {
      return { action: 'filter', level, levelName, reason: 'quarantined', retryAfterMs: ipEntry.blockedUntil - now };
    }

    if (level === 0) return { action: 'allow', level, levelName };

    const ipRate = ipEntry.rc.rate(1000).eventsPerSec;
    const cap = this._capForLevel(protocol, level);

    if (ipRate < cap) return { action: 'allow', level, levelName };

    ipEntry.violations++;
    if (level >= 3) {
      ipEntry.blockedUntil = now + FILTER_COOLDOWN_MS;
      return { action: 'filter', level, levelName, reason: `source rate ${ipRate.toFixed(1)}/s over budget`, retryAfterMs: FILTER_COOLDOWN_MS };
    }
    const action = level === 1 ? 'rate_limit' : 'conn_limit';
    return { action, level, levelName, reason: `source rate ${ipRate.toFixed(1)}/s over ${cap}/s cap`, retryAfterMs: 1000 };
  }

  /** TCP-specific: should a new connection from this IP be accepted at all? */
  allowConnection(ip, ipEntry) {
    if (!this.armed) return true;
    const level = this.state.tcp.level;
    if (level < 2) return true;
    const cap = THRESHOLDS.tcp.connCap[level - 2]; // level2 -> connCap[0], level3 -> connCap[1]
    return ipEntry.connections < cap;
  }

  snapshot() {
    const protocols = {};
    for (const p of Object.keys(THRESHOLDS)) {
      protocols[p] = {
        level: this.state[p].level,
        levelName: LEVEL_NAMES[this.state[p].level],
        rate: Math.round(this.state[p].rate * 100) / 100,
        thresholds: THRESHOLDS[p].global,
      };
    }
    return { armed: this.armed, protocols, log: this.log.slice(-40) };
  }
}

module.exports = { Apad, LEVEL_NAMES, THRESHOLDS };
