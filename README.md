# Sonar — PCAP Network Analyzer

> High-precision network traffic analysis directly in your browser. Zero data exfiltration — all processing happens server-side in your own infrastructure.

![Landing page](pcaplens/frontend/screen.png)

## Features

- **Packet table** — browse all packets with protocol, source/destination, length, and info columns
- **Timeline** — traffic volume chart over time (D3)
- **Conversation graph** — interactive host-to-host topology (Cytoscape)
- **Follow TCP stream** — reassemble and read raw TCP payloads
- **IOC export** — extract Indicators of Compromise (JSON / STIX / CSV)
- **Credential detection** — surface cleartext credentials from supported protocols
- Supports `.pcap` and `.pcapng` files up to **500 MB**

![Analysis page](pcaplens/frontend/screenshotfront.png)

## Stack

| Layer | Technology |
|---|---|
| Frontend | Nuxt 3, Vue 3, React (islands), TailwindCSS v4, D3, Cytoscape |
| API | Elysia (Bun runtime) |
| Packet parsing | Scapy (Python 3) |
| Containers | Docker + Docker Compose |

## Quick start (Docker)

```bash
git clone https://github.com/eternalsystem/sonar.git
cd sonar/pcaplens
docker compose up --build
```

| Service | URL |
|---|---|
| Frontend | http://localhost:3008 |
| API | http://localhost:3007 |

> Ports are bound to `127.0.0.1` by default. Put a reverse proxy (nginx, Caddy…) in front for public exposure.

## Local development (without Docker)

### Prerequisites

- [Bun](https://bun.sh) >= 1.0
- Python 3 + Scapy (`pip install scapy`)
- Node.js >= 20 (for Nuxt)

### API

```bash
cd pcaplens/api
cp .env.example .env   # adjust if needed
bun install
bun dev                # http://localhost:3005
```

### Frontend

```bash
cd pcaplens/frontend
cp .env.example .env   # set NUXT_PUBLIC_API_URL=http://localhost:3005
bun install
bun run dev            # http://localhost:3000
```

## Environment variables

**.env for API** (`pcaplens/api/.env`):

```env
PORT=3005
UPLOAD_DIR=/tmp/pcaplens
MAX_FILE_SIZE_MB=500
PYTHON_BIN=python3
```

**.env for Frontend** (`pcaplens/frontend/.env`):

```env
NUXT_PUBLIC_API_URL=http://localhost:3005
```

## API routes

| Method | Route | Description |
|---|---|---|
| `GET` | `/health` | Health check |
| `POST` | `/upload` | Upload a PCAP file (max 500 MB) |
| `GET` | `/analysis/:id` | Packet list (first 5 000 packets) |
| `GET` | `/analysis/:id/stream/:streamId` | Follow TCP stream |
| `GET` | `/analysis/:id/export?format=json\|stix\|csv` | Export IOCs |

## Project structure

```
sonar/
└── pcaplens/
    ├── api/                  # Elysia (Bun) backend
    │   └── src/
    │       ├── routes/       # upload, analysis, stream, export
    │       ├── services/     # parser, session, ioc, file-extractor
    │       ├── schemas/      # Elysia type schemas
    │       └── python/       # Scapy analysis scripts
    ├── frontend/             # Nuxt 3 frontend
    │   ├── components/
    │   │   ├── analysis/     # PacketTable, TimelineChart, ConversationGraph, …
    │   │   ├── ui/           # Badge, Spinner, Tooltip
    │   │   └── upload/       # DropZone
    │   ├── composables/      # useAnalysis, useApiUrl, useFilterStore, …
    │   ├── pages/            # index, analysis/[id]
    │   └── stores/           # analysis (Pinia)
    ├── Dockerfile.api
    ├── Dockerfile.frontend
    └── docker-compose.yml
```

## License

MIT
