'use strict';

const fs = require('fs');
const path = require('path');
const http = require('http');
const https = require('https');

const { TelemetryStore } = require('./telemetry');
const { Apad } = require('./defense');
const { buildHttpApp } = require('./httpApp');
const { startTcpServer } = require('./tcpServer');
const { startUdpServer } = require('./udpServer');
const { startIcmpMonitor } = require('./icmp');
const { createWsHub } = require('./wsHub');
const { AttackRunner } = require('./attackRunner');

const HTTP_PORT = process.env.HTTP_PORT || 3000;
const HTTPS_PORT = process.env.HTTPS_PORT || 3443;
const TCP_PORT = process.env.TCP_PORT || 4000;
const UDP_PORT = process.env.UDP_PORT || 4001;
const CERT_DIR = path.join(__dirname, '..', '..', 'certs');

const telemetry = new TelemetryStore();
const defense = new Apad(telemetry);
const attackRunner = new AttackRunner();

// --- HTTP (plain) ---
const httpApp = buildHttpApp({ protocolName: 'http', telemetry, defense, attackRunner });
const httpServer = http.createServer(httpApp);

// --- HTTPS (TLS 1.3 via Node's standard tls stack) ---
let httpsServer = null;
const keyPath = path.join(CERT_DIR, 'server.key');
const certPath = path.join(CERT_DIR, 'server.crt');
if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
  const httpsApp = buildHttpApp({ protocolName: 'https', telemetry, defense, attackRunner });
  httpsServer = https.createServer(
    { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath), minVersion: 'TLSv1.2' },
    httpsApp
  );
} else {
  console.warn('[https] no cert found at certs/server.{key,crt} - run scripts/gen-certs.sh to enable HTTPS. Skipping TLS listener.');
}

// --- WebSocket hub (dashboard feed), riding on the HTTP server ---
const wsHub = createWsHub({ server: httpServer, telemetry, defense, attackRunner });
if (httpsServer) createWsHub({ server: httpsServer, telemetry, defense, attackRunner });

// --- Transport/Internet layer demo services ---
startTcpServer({ port: TCP_PORT, telemetry, defense });
startUdpServer({ port: UDP_PORT, telemetry, defense });
startIcmpMonitor({ telemetry });

// --- APAD evaluation + broadcast loop ---
setInterval(() => {
  defense.tick();
  wsHub.tick();
}, 500);

httpServer.listen(HTTP_PORT, () => {
  console.log(`\nDDoS Lab target server`);
  console.log(`  HTTP        http://localhost:${HTTP_PORT}`);
  if (httpsServer) console.log(`  HTTPS       https://localhost:${HTTPS_PORT}`);
  console.log(`  TCP demo    127.0.0.1:${TCP_PORT}`);
  console.log(`  UDP demo    127.0.0.1:${UDP_PORT}`);
  console.log(`  Dashboard   http://localhost:${HTTP_PORT}/  (and via nginx on :8080 / :8443)\n`);
});

if (httpsServer) {
  httpsServer.listen(HTTPS_PORT, () => console.log(`[https] listening on :${HTTPS_PORT}`));
}

process.on('SIGINT', () => {
  attackRunner.stopAll();
  process.exit(0);
});
