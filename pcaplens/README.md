# PcapLens

Analyseur de fichiers PCAP/PCAPng en ligne.

## Architecture

```
pcaplens/
├── frontend/   # Nuxt 3 SPA + React islands
└── api/        # Elysia (Bun) + Scapy (Python)
```

## Prérequis

```bash
# Bun (runtime + package manager)
curl -fsSL https://bun.sh/install | bash

# Python + Scapy
pip install scapy

# Node.js 20+ (pour Nuxt)
```

## Démarrage rapide

### API (port 3001)

```bash
cd api
bun install
bun dev
```

### Frontend (port 3000)

```bash
cd frontend
npm install   # ou: bun install
npm run dev
```

Ouvrir http://localhost:3000

## Workflow

1. Déposer un `.pcap` ou `.pcapng` sur la page d'accueil
2. L'API valide le magic number, stocke le fichier dans `/tmp/pcaplens`
3. Scapy analyse le fichier en arrière-plan (subprocess Python)
4. Le frontend poll `/analysis/:id` toutes les 1.5s
5. À `status === "done"` : table de paquets, timeline, graphe de conversations, follow stream TCP, export IOC

## Routes API

| Méthode | Route | Description |
|---------|-------|-------------|
| POST | `/upload` | Upload fichier PCAP (max 500MB) |
| GET | `/analysis/:id` | Résultats (5000 premiers paquets) |
| GET | `/analysis/:id/stream/:streamId` | Follow stream TCP |
| GET | `/analysis/:id/export?format=json\|stix\|csv` | Export IOC |
| GET | `/health` | Health check |

## Variables d'environnement

**API** (`api/.env`):
```
PORT=3001
UPLOAD_DIR=/tmp/pcaplens
PYTHON_BIN=python3
```

**Frontend** (`frontend/.env`):
```
NUXT_PUBLIC_API_URL=http://localhost:3001
```
