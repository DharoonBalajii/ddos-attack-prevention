'use strict';

const { spawn } = require('child_process');
const path = require('path');
const EventEmitter = require('events');
const crypto = require('crypto');

const ATTACKER_SCRIPT = path.join(__dirname, '..', '..', 'attacker', 'attack.js');

/**
 * Spawns attacker/attack.js as a child process so the dashboard can launch
 * traffic generators with a click instead of needing a second terminal. The
 * script itself is a standalone CLI and refuses anything but a loopback
 * target - this runner also hardcodes the target, it never forwards a
 * user-supplied host.
 */
class AttackRunner extends EventEmitter {
  constructor() {
    super();
    this.running = new Map(); // id -> { proc, type, startedAt, lastStats }
  }

  start({ type, port, rate, duration, concurrency }) {
    const id = crypto.randomBytes(4).toString('hex');
    const args = [
      ATTACKER_SCRIPT,
      '--type', type,
      '--target', '127.0.0.1',
      '--port', String(port),
      '--rate', String(rate),
      '--duration', String(duration),
      '--concurrency', String(concurrency || 20),
    ];
    const proc = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const record = { id, proc, type, startedAt: Date.now(), lastStats: null };
    this.running.set(id, record);
    this.emit('started', { id, type, port, rate, duration });

    let buf = '';
    proc.stdout.on('data', (chunk) => {
      buf += chunk.toString('utf8');
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try {
          const stats = JSON.parse(line);
          record.lastStats = stats;
          this.emit('stats', { id, type, stats });
        } catch {
          /* non-JSON log line, ignore */
        }
      }
    });
    proc.stderr.on('data', (chunk) => {
      this.emit('log', { id, type, line: chunk.toString('utf8').trim() });
    });
    proc.on('close', (code) => {
      this.running.delete(id);
      this.emit('finished', { id, type, code });
    });

    return id;
  }

  stop(id) {
    const r = this.running.get(id);
    if (!r) return false;
    r.proc.kill('SIGTERM');
    return true;
  }

  stopAll() {
    for (const id of this.running.keys()) this.stop(id);
  }

  list() {
    return [...this.running.values()].map((r) => ({
      id: r.id,
      type: r.type,
      startedAt: r.startedAt,
      lastStats: r.lastStats,
    }));
  }
}

module.exports = { AttackRunner };
