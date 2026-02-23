# AETOS — Apex Payload Deployment Platform

> *Named for the eagle of Zeus — silent, patient, inescapable.*

## Architecture Overview

Three-stage deployment chain with full infrastructure decoupling. The C2 server's
true identity is never exposed to the agent network.

```
┌──────────┐     HTTPS      ┌─────────────┐     Tor      ┌──────────────┐
│  Agent   │ ──────────────▶│ Redirector   │ ───────────▶│  C2 Server   │
│ (Target) │  Browser-like  │ (Disposable  │  .onion svc │ (Hidden Svc) │
│          │  traffic       │  Nginx VPS)  │             │              │
└──────────┘                └─────────────┘             └──────────────┘
     │                           │                            │
     │  Stage 1: Stager          │  Reverse Proxy             │  Tor Hidden Service
     │  Stage 2: Downloader      │  Malleable Profiles        │  PostgreSQL Backend
     │  Stage 3: Payload (mem)   │  GeoIP Filtering           │  Metamorphic Engine
     │                           │  Legit Site Mirror          │  Operator Dashboard
     └───────────────────────────┴────────────────────────────┘
```

## Kill Chain

```
1. STAGER (Python/Bash)
   └─▶ Polymorphic, single-use, unique per generation
   └─▶ XOR-encoded URL, random variable names, junk code
   └─▶ Fetches Downloader, executes via memfd_create (zero disk)

2. DOWNLOADER (C++ native binary)
   └─▶ Multi-layer evasion: CPUID, DMI, MAC, timing, ptrace
   └─▶ Rotates through Redirector list on failure
   └─▶ ECDH key exchange → AES-256-GCM session
   └─▶ Decrypts payload in memory buffer
   └─▶ Injects via memfd_create / process hollowing
   └─▶ Self-destructs: wipes memory, scrubs /proc/self

3. C2 SERVER (Python/FastAPI + PostgreSQL)
   └─▶ Tor .onion hidden service only
   └─▶ HMAC-SHA256 challenge-response agent auth
   └─▶ Metamorphic engine: unique binary per agent per request
   └─▶ Tasking API: START_MINING, UPDATE, SELF_DESTRUCT, etc.
   └─▶ Real-time WebSocket operator dashboard

4. REDIRECTOR (Nginx + Tor)
   └─▶ Malleable HTTP profiles (mimic CDN/API traffic)
   └─▶ GeoIP filtering (block analyst regions)
   └─▶ Legitimate website mirror as cover
   └─▶ Disposable — burn and rotate
```

## Project Structure

```
AETOS/
├── stager/
│   ├── generate_stager.py        # Polymorphic stager generator
│   └── templates/
│       ├── stager_py.tpl         # Python stager template
│       └── stager_sh.tpl         # Bash stager template
├── downloader/
│   ├── CMakeLists.txt
│   ├── build.sh
│   ├── include/
│   │   ├── config.h              # Hardcoded redirector list, crypto params
│   │   ├── evasion.h             # Anti-VM, anti-debug declarations
│   │   ├── comms.h               # HTTPS communication layer
│   │   ├── crypto.h              # ECDH + AES-256-GCM
│   │   └── injector.h            # memfd_create injection
│   └── src/
│       ├── main.cpp              # Orchestration entry point
│       ├── evasion.cpp           # Evasion implementation
│       ├── comms.cpp             # Communication implementation
│       ├── crypto.cpp            # Cryptographic operations
│       └── injector.cpp          # Fileless injection + self-destruct
├── c2/
│   ├── requirements.txt
│   ├── config.py                 # C2 configuration
│   ├── models.py                 # SQLAlchemy ORM models
│   ├── auth.py                   # Agent authentication (HMAC challenge-response)
│   ├── server.py                 # FastAPI application
│   ├── tasking.py                # Task management engine
│   ├── metamorphic/
│   │   ├── __init__.py
│   │   ├── engine.py             # Metamorphic engine core
│   │   ├── transforms.py         # Code transformation functions
│   │   └── compiler.py           # On-the-fly compilation
│   ├── frontend/
│   │   ├── index.html            # Operator dashboard
│   │   ├── style.css             # Dashboard styling
│   │   └── app.js                # Dashboard logic + WebSocket
│   ├── deploy_c2.sh              # Automated C2 deployment
│   └── torrc.example             # Tor configuration template
├── redirector/
│   ├── nginx.conf                # Malleable reverse proxy config
│   ├── setup_redirector.sh       # Automated redirector setup
│   └── torrc                     # Tor client config for redirector
└── docs/
    └── DEPLOYMENT.md             # Full deployment guide
```

## Build Requirements

### Downloader (Build Host)
- GCC 11+ or Clang 14+
- CMake 3.20+
- OpenSSL 3.x development headers
- libcurl development headers

### C2 Server
- Python 3.11+
- PostgreSQL 15+
- Tor daemon
- GCC/G++ (for metamorphic compilation)

### Redirector
- Nginx 1.24+
- Tor client
- certbot (Let's Encrypt)

## OPSEC Notes

- C2 server IP is **never** exposed to agent traffic
- All agent-C2 communication traverses Tor via disposable redirectors
- Every payload delivery produces a **unique binary hash** (metamorphic engine)
- Agents authenticate via HMAC-SHA256 challenge-response (no static passwords)
- Dead man's switch: agents self-destruct after configurable C2 silence period
- Redirectors are disposable — burn and rotate on compromise suspicion
- Stagers are polymorphic — no two instances share the same signature
