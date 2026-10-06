# DDoS Attack Simulation and Network Defense Lab

**Computer Networks — BACSE203 — Assessment 7**

A controlled, local network lab that hosts a real website behind nginx, generates
controlled normal/abnormal traffic against it, and defends it with **APAD**
(Adaptive Protocol-Aware DDoS Defense) — a live control loop that watches
per-protocol telemetry and escalates/de-escalates rate limiting, connection
limiting, and filtering in real time. Everything targets `127.0.0.1` only.

## Architecture

```
                    ┌─────────────────────────────────────────────┐
                    │                 attacker/attack.js           │
                    │   normal / http-flood / tcp-flood / udp-flood│
                    │        (loopback-only, refuses any           │
                    │         non-127.0.0.1 target)                │
                    └───────────────────┬───────────────────────────┘
                                         │ HTTP(S) :8080/:8443, or
                                         │ raw TCP/UDP direct to backend
                                         ▼
                    ┌─────────────────────────────────────────────┐
                    │                    nginx                     │
                    │  reverse proxy + TLS termination (:8443)      │
                    │  static baseline defense: limit_req/limit_conn│
                    └───────────────────┬───────────────────────────┘
                                         │ proxy_pass :3000
                                         ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │                    server/  (Node.js target application)          │
  │                                                                    │
  │  HTTP :3000   HTTPS :3443   TCP :4000   UDP :4001   ICMP (ping)    │
  │      │            │            │           │            │         │
  │      └────────────┴─────┬──────┴───────────┴────────────┘         │
  │                          ▼                                        │
  │                 telemetry.js (per-protocol, per-IP                │
  │                 sliding-window rate counters)                     │
  │                          │                                        │
  │                          ▼                                        │
  │             defense.js — APAD adaptive defense engine              │
  │        MONITOR → RATE_LIMIT → CONN_LIMIT → FILTER  (per protocol) │
  │                          │                                        │
  │                          ▼                                        │
  │         wsHub.js — pushes live snapshots + decision log over       │
  │                     WebSocket (/ws) to the dashboard               │
  └──────────────────────────┬───────────────────────────────────────┘
                              ▼
                 server/public/ — the live dashboard
                 (protocol scope cards, attack console, APAD log)
```

## Protocols implemented

Each is implemented using the operating system's own networking stack /
standard libraries (Node's `net`, `dgram`, `http`, `https`, `tls` modules,
plus the OS `ping` utility for ICMP) — not reimplemented from scratch — so
their behaviour under load is the real thing, not a simulation of it.

| Protocol | Layer | RFC | Where |
|---|---|---|---|
| TCP | L4 Transport | RFC 9293 | `server/src/tcpServer.js`, port 4000 |
| UDP | L4 Transport | RFC 768 | `server/src/udpServer.js`, port 4001 |
| IPv4 | L3 Internet | RFC 791 | derived view over all other protocols (`telemetry.js`) |
| ICMP | L3 Diagnostics | RFC 792 | `server/src/icmp.js` (periodic OS `ping`) |
| HTTP | L7 Application | RFC 9110 | `server/src/httpApp.js`, port 3000 (and nginx :8080) |
| HTTPS | L7 Application + TLS 1.3 | RFC 9110 + RFC 8446 | `server/src/httpApp.js`, port 3443 (and nginx :8443) |

## APAD — the adaptive defense layer

This is the project's own control loop (`server/src/defense.js`), distinct
from nginx's static `limit_req`/`limit_conn` baseline. Every 500ms it reads
each protocol's live global event rate and walks a four-stage ladder:

| Level | Name | Behaviour |
|---|---|---|
| 0 | MONITOR | Everything allowed, telemetry only |
| 1 | RATE_LIMIT | Per-source budget tightened to a moderate cap |
| 2 | CONN_LIMIT | Budget tightened further; TCP also caps concurrent connections per source |
| 3 | FILTER | Sources still over budget are dropped outright and quarantined for 5s |

**Escalation is immediate** — a flood gets a reaction within one 500ms tick.
**De-escalation requires ~2s of sustained calm** (4 consecutive ticks) before
stepping down one rung at a time, so the system doesn't flap while an attack
tapers off.

Critically, the decision is also **per source IP**: the global level sets how
tight the budget is, but each client is judged on its own rate. A well-behaved
client sharing the network with an attacker keeps its service; only sources
actually over budget get limited or filtered. That's the "protocol-aware"
half of the name — HTTP, TCP and UDP misbehave differently, so each has its
own thresholds and its own enforcement action (reject-with-429, destroy-socket,
or drop-datagram respectively).

Default global thresholds (events/sec) — see `THRESHOLDS` in `defense.js`:

| Protocol | RATE_LIMIT | CONN_LIMIT | FILTER |
|---|---|---|---|
| HTTP | 25/s | 80/s | 200/s |
| HTTPS | 20/s | 70/s | 180/s |
| TCP | 20/s | 60/s | 150/s |
| UDP | 50/s | 150/s | 400/s |

IPv4 and ICMP are **observational only** — APAD reads them for context but
doesn't enforce against them directly, matching how these layers behave in
practice (you don't rate-limit IP itself; you rate-limit what's riding on it).

Toggle APAD off from the dashboard ("APAD ARMED" button) to demonstrate the
*undefended* baseline — useful for a before/after comparison in your report.
nginx's `limit_req`/`limit_conn` still apply even with APAD disarmed, since
that's a separate, static layer.

## Running it

Requires macOS with Homebrew, Node.js (already used here: v26), and OpenSSL.

```bash
# One-time: install nginx, generate a self-signed TLS cert, install deps
brew install nginx          # already done if you're reading this after setup
./scripts/gen-certs.sh
cd server && npm install && cd ..

# Every time: bring up nginx + the target server
./scripts/start.sh
```

Then open **http://localhost:3000** (direct) or **http://localhost:8080**
(through nginx) for the dashboard. HTTPS variants: `https://localhost:3443`
and `https://localhost:8443` (self-signed cert — your browser will warn once).

Stop everything with `./scripts/stop.sh`.

### Generating traffic

From the dashboard's **Traffic Generator** panel: pick a pattern (normal
baseline / HTTP flood / TCP flood / UDP flood), set rate/duration/concurrency,
click **Launch**. Watch the protocol card's scope trace spike, the APAD
ladder climb, and the decision log explain each transition in real time.

Or from a terminal, using the CLI directly (useful for your own test runs or
screenshots for the report):

```bash
node attacker/attack.js --type normal --duration 30
node attacker/attack.js --type http   --rate 200 --duration 20 --concurrency 40
node attacker/attack.js --type tcp    --port 4000 --rate 100 --duration 15
node attacker/attack.js --type udp    --port 4001 --rate 300 --duration 15
```

The script refuses to run against anything other than `127.0.0.1` /
`localhost` / `::1` — it's a lab tool for this lab's own server, not a
general-purpose stress tool.

## Suggested demo script (for your writeup / viva)

1. Show the dashboard idle: all six protocol cards at MONITOR, scope traces flat.
2. Launch **Normal baseline** — show traffic on the cards without tripping APAD.
3. Launch **HTTP flood** at a high rate — narrate the ladder climbing
   (MONITOR → RATE_LIMIT → CONN_LIMIT → FILTER) in the decision log, and the
   HTTP card's `rejected` counter climbing while `sources` stays at 1 (your
   own attacker).
4. Toggle **APAD DISARMED**, repeat the same flood — show the backend's
   latency/error metrics degrade with no mitigation, versus the defended run.
   Re-arm afterward.
5. Repeat for TCP flood (watch `active`/`failed` connections) and UDP flood
   (watch bandwidth and the silent-drop behaviour — no response, no error, by
   design, since UDP has no handshake to refuse).
6. Point out nginx's own `limit_req`/`limit_conn` (`nginx/ddos-lab.conf`) as
   the static baseline APAD improves on: fixed ceiling, no per-source
   nuance, no awareness of which protocol or how traffic is actually behaving.

## File map

```
server/src/index.js        entrypoint — wires everything together
server/src/telemetry.js    per-protocol, per-IP sliding-window rate counters
server/src/defense.js      APAD engine (the ladder, thresholds, decisions)
server/src/httpApp.js      Express app: APAD-gated routes, REST API
server/src/tcpServer.js    raw TCP demo service + enforcement
server/src/udpServer.js    raw UDP demo service + enforcement
server/src/icmp.js         periodic OS ping → ICMP telemetry
server/src/wsHub.js        WebSocket broadcast to the dashboard
server/src/attackRunner.js spawns attacker/attack.js from the dashboard UI
server/public/             the dashboard (index.html, styles.css, app.js)
attacker/attack.js         standalone, loopback-only traffic generator CLI
nginx/ddos-lab.conf        reverse proxy + TLS + static rate/conn limiting
scripts/gen-certs.sh       self-signed cert for TLS 1.3 demo
scripts/setup-nginx.sh     links the nginx conf in and (re)starts nginx
scripts/start.sh / stop.sh convenience wrappers
```

## Scope and safety

All traffic in this lab — normal and "attack" alike — targets `127.0.0.1`
only, generated by `attacker/attack.js` running on the same machine as the
target server. There is no external network traffic involved; this is a
closed loopback environment for coursework demonstration, equivalent to
load-testing your own local application.
