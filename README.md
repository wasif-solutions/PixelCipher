# PixelCipher

**AES-256-GCM Image Encryption and Visual Cryptography Analysis Laboratory**

PixelCipher is a full-stack information security project for encrypting images, validating cryptographic packages, measuring security properties, and demonstrating authenticated encryption. It provides a React interface, a FastAPI backend, PostgreSQL storage, and a structured `.pxc` package format.

[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React-61DAFB?logo=react&logoColor=0b1117)](https://react.dev/)
[![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL-4169E1?logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Deployment-Docker-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)

> **Educational prototype:** PixelCipher is not a certified security product. Use synthetic or non-sensitive images only.

## Highlights

- AES-256-GCM encryption with a 256-bit key and 96-bit random nonce
- Authenticated decryption using a 128-bit GCM tag and authenticated header data
- CSPRNG-generated, supplied, or PBKDF2-HMAC-SHA256 password-derived keys
- Structured `.pxc` packages containing metadata, nonce, ciphertext, tag, and dimensions
- Entropy, adjacent-pixel correlation, chi-square uniformity, and histogram analysis
- Tamper tests for ciphertext, nonce, header, and authentication tag components
- AES-ECB educational baseline for demonstrating deterministic image encryption weaknesses
- Encryption and decryption performance benchmarks
- JWT authentication, PBKDF2 password hashing, rate limiting, history, and report exports
- Responsive React interface with processing-stage indicators

## System Overview

```mermaid
flowchart LR
    Browser[React Web Client] -->|REST / JWT| Nginx[Nginx Reverse Proxy]
    Nginx -->|/api| API[FastAPI Backend]
    API --> Crypto[Crypto and Key Services]
    API --> Analysis[Analysis Service]
    API --> Auth[Authentication Service]
    API --> History[History and Audit Services]
    API --> Database[(PostgreSQL)]
```

The frontend runs on port `8080` and forwards API requests to the backend. The backend exposes versioned routes under `/api/v1/pixelcipher` and uses PostgreSQL for users and operation records.

## Core Features

### Encryption and Decryption

- Upload an image or use a built-in sample
- Validate format, dimensions, pixel count, and file size
- Generate a 256-bit key with a cryptographically secure random source
- Use direct key input or derive a key from a password
- Download a `.pxc` package and view the visual ciphertext
- Reconstruct the original PNG only after GCM authentication succeeds
- Review SHA-256 hashes, key fingerprints, nonce, tag, and processing stages

### Security Analysis

The analysis view compares original, GCM ciphertext, and AES-ECB baseline images using:

- Shannon entropy
- Horizontal, vertical, and diagonal pixel correlation
- Chi-square uniformity testing
- Pixel histograms and channel-level metrics
- Visual scatter and comparison charts

These metrics detect observable statistical structure; they are not mathematical proofs of cryptographic security.

### Tamper Detection

Tamper tests modify isolated copies of a `.pxc` package and attempt authenticated decryption. Supported targets include ciphertext, nonce, header data, and GCM tag. Modified packages should fail verification and expose no plaintext.

### History and Reporting

Authenticated users can review successful and failed operations, inspect cryptographic metadata, delete history entries, and download HTML or PDF reports.

## Technology Stack

| Layer | Technologies |
|---|---|
| Frontend | React 18, TypeScript, Vite, Tailwind CSS, Recharts, Lucide React |
| Backend | Python 3.11+, FastAPI, Uvicorn, Pydantic, SQLAlchemy, Alembic |
| Cryptography | `cryptography` AESGCM, PBKDF2-HMAC-SHA256, SHA-256, JWT |
| Image processing | Pillow, NumPy |
| Database | PostgreSQL 16; SQLite for local tests/development |
| Deployment | Docker, Docker Compose, Nginx |
| Testing | Pytest, FastAPI TestClient, HTTPX |

## Prerequisites

- Docker Engine 24+ and Docker Compose v2, or
- Python 3.11+, Node.js 20+, npm, and PostgreSQL 15+

## Quick Start with Docker

From the project root:

```bash
cp .env.example .env
docker compose up --build -d
```

Open:

- Application: http://localhost:8080
- API documentation: http://localhost:8080/api/v1/pixelcipher/docs
- Health endpoint: http://localhost:8080/api/v1/pixelcipher/health

Stop the application:

```bash
docker compose down
```

Remove containers and the persistent PostgreSQL volume:

```bash
docker compose down -v
```

Linux users can launch the application with:

```bash
./run-pixelcipher.sh
```

The desktop launcher is available as `Run PixelCipher.desktop`.

## Local Development

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp ../.env.example .env
alembic upgrade head
uvicorn pixelcipher.main:app --reload --host 127.0.0.1 --port 8000
```

API documentation:

- http://127.0.0.1:8000/api/v1/pixelcipher/docs
- http://127.0.0.1:8000/api/v1/pixelcipher/redoc

Update `DATABASE_URL` in `.env` when using PostgreSQL. SQLite is primarily used by the isolated test configuration.

### Frontend

In a separate terminal:

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173.

Build and lint:

```bash
npm run build
npm run lint
```

## Environment Configuration

Copy `.env.example` to `.env` and replace defaults before deployment outside a trusted development machine.

| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | SQLAlchemy PostgreSQL or SQLite connection URL | PostgreSQL at `localhost:5432` |
| `JWT_SECRET_KEY` | JWT signing key | Ephemeral development secret if unset |
| `JWT_ALGORITHM` | JWT signing algorithm | `HS256` |
| `JWT_EXPIRE_MINUTES` | Access-token lifetime | `60` |
| `PBKDF2_ITERATIONS` | Password derivation iterations | `600000` minimum |
| `MAX_UPLOAD_BYTES` | Maximum uploaded image size | `10485760` bytes |
| `MAX_IMAGE_PIXELS` | Maximum decoded image pixel count | `25000000` |
| `CORS_ORIGINS` | Comma-separated allowed browser origins | Local Vite origins |
| `LOG_LEVEL` | Application logging level | `INFO` |

Set a strong `JWT_SECRET_KEY` and replace default database credentials for production-like use.

## API Summary

Authenticated endpoints require:

```text
Authorization: Bearer <access_token>
```

| Area | Endpoints |
|---|---|
| Authentication | `POST /auth/signup`, `POST /auth/login`, `GET /auth/me` |
| Cryptography | `GET /samples`, `POST /keys/generate`, `POST /encrypt`, `POST /decrypt`, `POST /tamper-test` |
| Analysis | `POST /analyze`, `POST /benchmark` |
| Image validation | `POST /images/validate` |
| History | `GET /operations`, `GET /operations/{id}`, `GET /operations/{id}/report`, `DELETE /operations` |
| Health | `GET /health` |

All routes are grouped below:

```text
/api/v1/pixelcipher
```

A ready-made Postman collection is available in `postman/PixelCipher.postman_collection.json`.

## Testing

Run the backend test suite:

```bash
cd backend
pytest
```

Useful variants:

```bash
pytest -v
pytest --cov=pixelcipher --cov-report=term-missing
ruff check .
```

Tests use isolated SQLite databases and resettable in-memory rate limiting.

## Project Structure

```text
PixelCipher/
├── backend/
│   ├── pixelcipher/
│   │   ├── core/         # Configuration, logging, errors, rate limiting
│   │   ├── models/       # SQLAlchemy entities and database setup
│   │   ├── routers/      # Versioned FastAPI routes
│   │   ├── schemas/      # Pydantic request and response models
│   │   └── services/     # Crypto, key, analysis, auth, history, reports
│   ├── alembic/          # Database migrations
│   └── tests/            # API, crypto, analysis, auth, and benchmark tests
├── frontend/
│   └── src/
│       ├── api/          # Typed backend client
│       ├── components/   # Application views and UI components
│       └── types/        # Shared frontend API types
├── docs/                 # SRS and project documentation
├── postman/              # Postman API collection
├── docker-compose.yml
├── docker-compose.override.yml
└── run-pixelcipher.sh
```

## Security Notes

- Store private keys and passwords outside committed source files and logs.
- GCM provides confidentiality and integrity for ciphertext and authenticated header metadata.
- The ECB view is intentionally insecure and exists only as an educational comparison.
- Statistical outputs describe visual properties and do not replace formal cryptographic review.
- Replace development credentials and JWT secrets before deployment to an internet-facing environment.
- Back up PostgreSQL data and protect downloaded `.pxc` packages according to their sensitivity.

## Documentation

Additional project documents are stored in `docs/`, including the Software Requirements Specification (SRS).

## Repository

Source: https://github.com/wasif-solutions/PixelCipher
