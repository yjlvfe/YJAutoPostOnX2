# YJAutoPostOnX2

Public, source-only repository containing two standalone systems for automated X (Twitter) content generation and scheduled publishing:

- **`Linux/`** — Electron desktop application for Linux (AppImage) featuring AI-assisted content generation, semantic deduplication, SQLite durable queue management, multi-profile scheduling, and Playwright-based X automation.
- **`Bot/`** — Node.js Telegram control bot and PostgreSQL-backed X publishing engine (`monolith` or split `ui` / `engine` roles), an isolated Python Direct-X JSON-line bridge, Arabic UI templates, and optional Docker VPN SOCKS5 & systemd templates.

> **Security Notice:** This repository contains **source code only**. It includes **no** API keys, Telegram bot tokens, account cookies, database dumps, private IPs, or environment files. All runtime credentials and operational state must be supplied externally on your host.

---

## Repository Layout

```text
YJAutoPostOnX2/
├── Linux/                              # Linux Desktop Application (Electron AppImage)
│   ├── dev/
│   │   ├── main.js                     # Electron main-process entry point & IPC handlers
│   │   ├── preload.js                  # Context-isolated preload bridge
│   │   ├── automation/                 # Content engine, semantic dedup, durable queue & X poster
│   │   ├── config/                     # Model provider rules (providers.json)
│   │   ├── security/                   # Config validation, migration & static security auditor
│   │   ├── ui/                         # Desktop RTL interface (HTML/CSS/JS)
│   │   └── utils/                      # Atomic JSON, logging & fatal error helpers
│   ├── vendor/                         # Vendored MIT puppeteer-extra-plugin-user-data-dir
│   ├── package.json
│   └── LICENSE
├── Bot/                                # Telegram Bot & X Publishing Engine
│   ├── src/
│   │   ├── index.js                    # Composition root & role router (monolith / ui / engine)
│   │   ├── runner.js                   # Monolith publishing loop, scheduling & rotation
│   │   ├── engineMain.js               # Split-plane X publishing engine entry point
│   │   ├── uiMain.js                   # Split-plane Telegram operator UI entry point
│   │   └── ...                         # PostgreSQL storage, queue, VPN manager, Telegram API/UI
│   ├── python/
│   │   ├── direct_x_bridge.py          # Isolated Direct-X JSON-line bridge (SOCKS5h)
│   │   └── direct_x_compat.py          # Compatibility helpers & failure classification
│   ├── templates/
│   │   └── ar.json                     # Arabic UI string & dashboard templates
│   ├── scripts/
│   │   └── migrate_pg.js               # PostgreSQL schema migration CLI
│   ├── docker/                         # Optional isolated VPN SOCKS5 container image & healthchecks
│   ├── systemd/                        # Generic systemd service & launcher templates
│   ├── .env.example                    # Safe environment variable template
│   ├── package.json
│   ├── requirements-direct-x.txt
│   └── LICENSE
├── .gitignore
├── LICENSE
└── README.md
```

---

## Prerequisites

- **Node.js `>= 22`** and `npm`
- **PostgreSQL** (required storage backend for `Bot/`)
- **Python 3** with a dedicated virtual environment for `Bot/requirements-direct-x.txt`
- **Docker** (optional, for `Bot/docker/Dockerfile.vpn`)

---

## Quick Start

### 1. `Linux/` — Desktop Application (AppImage)

```bash
cd Linux
npm ci
npm run rebuild:electron
npm start
```

Useful commands:
- `npm run audit` — Run the built-in static security auditor (`dev/security/auditor.js`)
- `npm run build:linux` — Package a Linux AppImage (`dist/YJAutoPostOnX2-*.AppImage`)

Configure your AI provider (OpenAI, Anthropic, Google Gemini, or a local OpenAI-compatible endpoint) directly inside the Settings screen. API keys are stored locally on your machine only.

### 2. `Bot/` — Telegram Bot & X Publishing Engine

1. Install Node.js dependencies:
   ```bash
   cd Bot
   npm ci
   ```

2. Create an isolated Python virtual environment for the Direct-X bridge:
   ```bash
   python3 -m venv .venv-direct-x
   .venv-direct-x/bin/pip install -r requirements-direct-x.txt
   ```

3. Provision PostgreSQL and apply migrations:
   ```bash
   cp .env.example .env.local
   chmod 600 .env.local
   # Edit .env.local with your own Telegram bot token, owner IDs, and PostgreSQL credentials
   npm run migrate:apply
   ```

4. Start the bot:
   ```bash
   npm start
   ```

---

## License

Licensed under the MIT License. See [LICENSE](LICENSE) for details and third-party notices.
