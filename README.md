# [WARDEN] SIEM // Telemetry & Alert Triage Studio

Pure HTML, CSS, and Vanilla JavaScript SIEM operational console with a clean root workspace and all source, server, configuration, internal docs, and tests organized under `src/`.

## Workspace Structure

```text
SIEM_Dashboard/
├── .agents/                 # Active antislop agent skills
├── .dockerignore            # Excludes .env, .git, docs, and tests from image build
├── .env                     # Local environment & server secrets (Git-ignored)
├── .env.example             # Tracked environment template
├── .gitignore               # Protects .env files from Git commits
├── docker-compose.yml       # Hardened container orchestration
├── Dockerfile               # Minimal non-root oven/bun:1-alpine image
├── package.json             # Zero-dependency Bun scripts
├── README.md                # Project overview
└── src/
    ├── config/
    │   └── env.js           # Environment loader, allowlist & CSP header builder
    ├── css/
    │   └── styles.css       # Solid Stone Light & Obsidian Zinc Dark design system
    ├── docs/
    │   ├── AGENTS.md        # Agent routing rules
    │   └── DESIGN.md        # Brand direction, WCAG ratios, and decision reasons
    ├── js/
    │   ├── data.js          # Initial RFC 5737 [SAMPLE TELEMETRY] dataset
    │   └── app.js           # Vanilla JS state store, hash router & SOC controls
    ├── tests/
    │   └── siem.test.js     # Zero-dependency security & anti-slop test suite
    ├── index.html           # Semantic app shell
    └── server.js            # Hardened Bun.serve static & runtime-config server
```

## Commands (Bun)

```bash
bun run start
bun test
```

## Docker

```bash
docker compose up -d --build
```
