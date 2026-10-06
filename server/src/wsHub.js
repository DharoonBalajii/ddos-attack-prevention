'use strict';

const { WebSocketServer } = require('ws');

/** Broadcasts live telemetry/defense snapshots and discrete events to every connected dashboard. */
function createWsHub({ server, telemetry, defense, attackRunner }) {
  const wss = new WebSocketServer({ server, path: '/ws' });

  const send = (ws, payload) => {
    if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(payload));
  };

  const broadcast = (payload) => {
    const data = JSON.stringify(payload);
    for (const client of wss.clients) {
      if (client.readyState === client.OPEN) client.send(data);
    }
  };

  wss.on('connection', (ws) => {
    send(ws, { type: 'snapshot', telemetry: telemetry.snapshot(), defense: defense.snapshot(), attacks: attackRunner.list() });
  });

  defense.on('log', (entry) => broadcast({ type: 'defense-log', entry }));
  attackRunner.on('started', (e) => broadcast({ type: 'attack-started', ...e }));
  attackRunner.on('stats', (e) => broadcast({ type: 'attack-stats', ...e }));
  attackRunner.on('finished', (e) => broadcast({ type: 'attack-finished', ...e }));

  const tick = () => {
    broadcast({ type: 'snapshot', telemetry: telemetry.snapshot(), defense: defense.snapshot(), attacks: attackRunner.list() });
  };

  return { wss, broadcast, tick };
}

module.exports = { createWsHub };
