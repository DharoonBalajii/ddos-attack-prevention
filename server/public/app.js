'use strict';

/* ==========================================================================
   Protocol registry — one entry per scope card. `ladder` points at the
   defense.protocols key for protocols APAD actually enforces; icmp/ipv4 are
   observational only (they drive detection signal, not enforcement) so they
   carry no ladder.
   ========================================================================== */

const PROTOCOLS = [
  {
    key: 'tcp', name: 'TCP', layer: 'L4 · Transport', rfc: 'RFC 9293', color: 'var(--c-tcp)',
    unit: 'conn/s', ladder: 'tcp',
    primary: (t) => t.tcp.eventsPerSec,
    stats: (t) => [
      ['active', t.tcp.activeConnections],
      ['failed', t.tcp.failedConnections],
      ['rtt', fmtMs(t.tcp.avgLatencyMs)],
      ['sources', t.tcp.trackedIps],
    ],
  },
  {
    key: 'udp', name: 'UDP', layer: 'L4 · Transport', rfc: 'RFC 768', color: 'var(--c-udp)',
    unit: 'pkt/s', ladder: 'udp',
    primary: (t) => t.udp.eventsPerSec,
    stats: (t) => [
      ['bandwidth', fmtBps(t.udp.bytesPerSec)],
      ['loss~', fmtPct(t.udp.errorsPerSec, t.udp.eventsPerSec)],
      ['sources', t.udp.trackedIps],
      ['total', t.udp.totalEvents],
    ],
  },
  {
    key: 'ipv4', name: 'IPv4', layer: 'L3 · Internet', rfc: 'RFC 791', color: 'var(--c-ipv4)',
    unit: 'pkt/s', ladder: null,
    primary: (t) => t.ipv4.eventsPerSec,
    stats: (t) => [
      ['sources', t.ipv4.distinctSources],
      ['bandwidth', fmtBps(t.ipv4.bytesPerSec)],
    ],
  },
  {
    key: 'icmp', name: 'ICMP', layer: 'L3 · Diagnostics', rfc: 'RFC 792', color: 'var(--c-icmp)',
    unit: 'ms rtt', ladder: null,
    primary: (t) => t.icmp.rttMs ?? 0,
    stats: (t) => [
      ['jitter', fmtMs(t.icmp.jitterMs)],
      ['loss', t.icmp.packetLossPct + '%'],
      ['sent', t.icmp.sent],
      ['avg rtt', fmtMs(t.icmp.avgRttMs)],
    ],
  },
  {
    key: 'http', name: 'HTTP', layer: 'L7 · Application', rfc: 'RFC 9110', color: 'var(--c-http)',
    unit: 'req/s', ladder: 'http',
    primary: (t) => t.http.eventsPerSec,
    stats: (t) => [
      ['latency', fmtMs(t.http.avgLatencyMs)],
      ['p95', fmtMs(t.http.p95LatencyMs)],
      ['rejected', t.http.failedConnections],
      ['sources', t.http.trackedIps],
    ],
  },
  {
    key: 'https', name: 'HTTPS', layer: 'L7 · TLS 1.3', rfc: 'RFC 8446', color: 'var(--c-https)',
    unit: 'req/s', ladder: 'https',
    primary: (t) => t.https.eventsPerSec,
    stats: (t) => [
      ['latency', fmtMs(t.https.avgLatencyMs)],
      ['p95', fmtMs(t.https.p95LatencyMs)],
      ['rejected', t.https.failedConnections],
      ['sources', t.https.trackedIps],
    ],
  },
];

const LEVEL_NAMES = ['MONITOR', 'RATE_LIMIT', 'CONN_LIMIT', 'FILTER'];
const LEVEL_COLORS = ['var(--status-good)', 'var(--status-warning)', 'var(--status-serious)', 'var(--status-critical)'];
const HISTORY_LEN = 60;

function fmtMs(v) { return (v ?? 0).toFixed ? v.toFixed(1) + 'ms' : '0ms'; }
function fmtBps(bps) {
  if (bps > 1024 * 1024) return (bps / 1024 / 1024).toFixed(2) + ' MB/s';
  if (bps > 1024) return (bps / 1024).toFixed(1) + ' KB/s';
  return Math.round(bps) + ' B/s';
}
function fmtPct(part, whole) { return whole ? Math.round((part / whole) * 100) + '%' : '0%'; }
function pad2(n) { return String(n).padStart(2, '0'); }
function fmtUptime(sec) {
  const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = Math.floor(sec % 60);
  return `${pad2(h)}:${pad2(m)}:${pad2(s)}`;
}

/* ==========================================================================
   Oscilloscope trace renderer
   ========================================================================== */

function resolveColor(cssVar) {
  const probe = document.createElement('span');
  probe.style.color = cssVar;
  document.body.appendChild(probe);
  const resolved = getComputedStyle(probe).color;
  probe.remove();
  return resolved;
}

function drawScope(canvas, buffer, colorCss) {
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const w = canvas.clientWidth || 280;
  const h = canvas.clientHeight || 64;
  if (canvas.width !== w * dpr || canvas.height !== h * dpr) {
    canvas.width = w * dpr;
    canvas.height = h * dpr;
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  // grid
  ctx.strokeStyle = 'rgba(207,247,227,0.07)';
  ctx.lineWidth = 1;
  for (let gx = 0; gx <= w; gx += w / 6) {
    ctx.beginPath(); ctx.moveTo(gx + 0.5, 0); ctx.lineTo(gx + 0.5, h); ctx.stroke();
  }
  for (let gy = 0; gy <= h; gy += h / 3) {
    ctx.beginPath(); ctx.moveTo(0, gy + 0.5); ctx.lineTo(w, gy + 0.5); ctx.stroke();
  }
  if (buffer.length < 2) return;

  const max = Math.max(...buffer, 1) * 1.2;
  const color = resolveColor(colorCss);

  ctx.beginPath();
  buffer.forEach((v, i) => {
    const x = (i / (HISTORY_LEN - 1)) * w;
    const y = h - (v / max) * (h - 6) - 3;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.strokeStyle = color;
  ctx.lineWidth = 1.6;
  ctx.shadowColor = color;
  ctx.shadowBlur = 5;
  ctx.lineJoin = 'round';
  ctx.stroke();
  ctx.shadowBlur = 0;

  const lastV = buffer[buffer.length - 1];
  const lastX = ((buffer.length - 1) / (HISTORY_LEN - 1)) * w;
  const lastY = h - (lastV / max) * (h - 6) - 3;
  ctx.beginPath();
  ctx.arc(lastX, lastY, 2.6, 0, Math.PI * 2);
  ctx.fillStyle = color;
  ctx.fill();
}

/* ==========================================================================
   Card setup
   ========================================================================== */

const grid = document.getElementById('protocol-grid');
const cardTpl = document.getElementById('protocol-card-template');
const cards = {};

for (const proto of PROTOCOLS) {
  const node = cardTpl.content.firstElementChild.cloneNode(true);
  node.dataset.protocol = proto.key;
  node.style.setProperty('--accent', proto.color);
  node.querySelector('.card-layer').textContent = proto.layer.split(' ')[0];
  node.querySelector('.card-name').textContent = proto.name;
  node.querySelector('.card-rfc').textContent = proto.rfc;
  node.querySelector('.card-primary-unit').textContent = proto.unit;
  if (!proto.ladder) {
    node.querySelector('.card-ladder').innerHTML = '<span class="ladder-label" style="margin-left:0;color:var(--ink-muted)">OBSERVATIONAL — APAD monitors, does not enforce</span>';
  }
  grid.appendChild(node);
  cards[proto.key] = { node, history: new Array(HISTORY_LEN).fill(0) };
}

function renderProtocolCard(proto, telemetry, defense) {
  const c = cards[proto.key];
  const value = proto.primary(telemetry) || 0;
  c.history.push(value);
  if (c.history.length > HISTORY_LEN) c.history.shift();

  c.node.querySelector('.card-primary-value').textContent =
    proto.key === 'icmp' ? value.toFixed(2) : Math.round(value);

  const statsEl = c.node.querySelector('.card-stats');
  statsEl.innerHTML = '';
  for (const [label, val] of proto.stats(telemetry)) {
    const row = document.createElement('div');
    row.innerHTML = `<span>${label}</span><b>${val}</b>`;
    statsEl.appendChild(row);
  }

  drawScope(c.node.querySelector('.card-scope'), c.history, proto.color);

  if (proto.ladder) {
    const d = defense.protocols[proto.ladder];
    const segs = c.node.querySelectorAll('.ladder-seg');
    segs.forEach((seg, i) => {
      seg.style.background = i < d.level ? LEVEL_COLORS[d.level] : 'var(--bg-well)';
      seg.style.borderColor = i < d.level ? LEVEL_COLORS[d.level] : 'var(--border)';
    });
    const labelEl = c.node.querySelector('.ladder-label');
    labelEl.textContent = d.levelName;
    labelEl.style.color = LEVEL_COLORS[d.level];
  }
}

/* ==========================================================================
   Defense ladder summary + log feed
   ========================================================================== */

const ladderRow = document.getElementById('ladder-row');
const logFeed = document.getElementById('log-feed');
const ladderItems = {};

for (const key of ['http', 'https', 'tcp', 'udp']) {
  const el = document.createElement('div');
  el.className = 'ladder-item';
  el.innerHTML = `
    <span class="lp-name">${key}</span>
    <span class="lp-bar">${[0, 1, 2].map((i) => `<span class="seg" data-i="${i}"></span>`).join('')}</span>
    <span class="lp-state">MONITOR</span>`;
  ladderRow.appendChild(el);
  ladderItems[key] = el;
}

function renderLadderSummary(defense) {
  for (const key of Object.keys(ladderItems)) {
    const d = defense.protocols[key];
    const el = ladderItems[key];
    el.querySelectorAll('.seg').forEach((seg, i) => {
      seg.style.background = i < d.level ? LEVEL_COLORS[d.level] : 'transparent';
      seg.style.borderColor = i < d.level ? LEVEL_COLORS[d.level] : 'var(--border)';
    });
    const state = el.querySelector('.lp-state');
    state.textContent = d.levelName;
    state.style.color = LEVEL_COLORS[d.level];
  }
}

function appendLogLine(entry) {
  const line = document.createElement('div');
  line.className = `log-line ${entry.kind}`;
  const t = new Date(entry.ts);
  const ts = `${pad2(t.getHours())}:${pad2(t.getMinutes())}:${pad2(t.getSeconds())}`;
  line.innerHTML = `<span class="ts">${ts}</span>${escapeHtml(entry.message)}`;
  logFeed.prepend(line);
  while (logFeed.children.length > 200) logFeed.removeChild(logFeed.lastChild);
}

function escapeHtml(s) {
  return s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
}

/* ==========================================================================
   Top bar
   ========================================================================== */

const elUptime = document.getElementById('r-uptime');
const elCpu = document.getElementById('r-cpu');
const armToggle = document.getElementById('arm-toggle');
const armLabel = document.getElementById('arm-label');
let currentArmed = true;

armToggle.addEventListener('click', async () => {
  currentArmed = !currentArmed;
  setArmUi(currentArmed);
  await fetch('/api/defense/mode', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ armed: currentArmed }),
  }).catch(() => {});
});

function setArmUi(armed) {
  armToggle.setAttribute('aria-pressed', String(armed));
  armLabel.textContent = armed ? 'APAD ARMED' : 'APAD DISARMED';
}

/* ==========================================================================
   Attack console
   ========================================================================== */

const typeSel = document.getElementById('attack-type');
const rateInput = document.getElementById('attack-rate');
const durInput = document.getElementById('attack-duration');
const concInput = document.getElementById('attack-concurrency');
const rateVal = document.getElementById('rate-val');
const durVal = document.getElementById('dur-val');
const concVal = document.getElementById('conc-val');
const runningList = document.getElementById('running-list');

rateInput.addEventListener('input', () => (rateVal.textContent = rateInput.value));
durInput.addEventListener('input', () => (durVal.textContent = durInput.value));
concInput.addEventListener('input', () => (concVal.textContent = concInput.value));

document.getElementById('attack-start').addEventListener('click', async () => {
  const body = {
    type: typeSel.value,
    rate: Number(rateInput.value),
    duration: Number(durInput.value),
    concurrency: Number(concInput.value),
  };
  await fetch('/api/attack/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }).catch(() => {});
});

document.getElementById('attack-stop').addEventListener('click', async () => {
  await fetch('/api/attack/stop', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }).catch(() => {});
});

const runningAttacks = new Map();

function renderRunningList() {
  if (runningAttacks.size === 0) {
    runningList.innerHTML = '<p class="empty-note">No traffic generators running.</p>';
    return;
  }
  runningList.innerHTML = '';
  for (const [id, info] of runningAttacks) {
    const el = document.createElement('div');
    el.className = 'run-item';
    const s = info.stats;
    const statsText = s ? `sent ${s.sent} · ok ${s.ok} · failed ${s.failed} · ${s.avgLatencyMs}ms` : 'starting…';
    el.innerHTML = `<span class="run-type">${info.type}</span><span class="run-stats">${statsText}</span>`;
    runningList.appendChild(el);
  }
}

/* ==========================================================================
   WebSocket feed
   ========================================================================== */

function connectWs() {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const ws = new WebSocket(`${proto}://${location.host}/ws`);

  ws.addEventListener('message', (ev) => {
    const msg = JSON.parse(ev.data);
    switch (msg.type) {
      case 'snapshot': {
        for (const proto of PROTOCOLS) renderProtocolCard(proto, msg.telemetry, msg.defense);
        renderLadderSummary(msg.defense);
        currentArmed = msg.defense.armed;
        setArmUi(currentArmed);
        elUptime.textContent = fmtUptime(msg.telemetry.system.uptimeSec);
        elCpu.textContent = `${msg.telemetry.system.cpuLoad1m} load / ${msg.telemetry.system.memUsedPct}% mem`;
        runningAttacks.clear();
        for (const a of msg.attacks || []) runningAttacks.set(a.id, { type: a.type, stats: a.lastStats });
        renderRunningList();
        if (!logFeed.children.length) {
          for (const entry of msg.defense.log) appendLogLine(entry);
        }
        break;
      }
      case 'defense-log':
        appendLogLine(msg.entry);
        break;
      case 'attack-started':
        runningAttacks.set(msg.id, { type: msg.type, stats: null });
        renderRunningList();
        break;
      case 'attack-stats':
        if (runningAttacks.has(msg.id)) {
          runningAttacks.get(msg.id).stats = msg.stats;
          renderRunningList();
        }
        break;
      case 'attack-finished':
        runningAttacks.delete(msg.id);
        renderRunningList();
        break;
    }
  });

  ws.addEventListener('close', () => setTimeout(connectWs, 1500));
  ws.addEventListener('error', () => ws.close());
}

connectWs();
