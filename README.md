# DARKWEB - Automated Cyber Threat Intelligence Platform

A FastAPI-based platform for collecting, analyzing, and alerting on threat intelligence from multiple sources.

## Features

### Phase 1-3: Data Collection & Processing
- **CISA KEV**: Known Exploited Vulnerabilities catalog
- **CERT-IN**: India Computer Emergency Response Team advisories  
- **NVD**: National Vulnerability Database with incremental sync

### Phase 4: IOC Detection Engine
- **IP Address Detection**: TOR exit nodes, VPN providers, bulletproof hosting
- **Domain Detection**: Suspicious TLDs, malicious infrastructure
- **Crypto Wallet Detection**: Bitcoin, Ethereum wallet monitoring
- **Private IP Filtering**: RFC 1918 ranges excluded from detection

### Phase 5: Alert Management & Notification System
- **Alert Generation**: Automated from IOC detection and threat scoring
- **Channels**: Email (SMTP), Slack webhook, generic webhook
- **Authentication**: API key protected endpoints
- **Rate Limiting**: Configurable per-client request limits

## Installation

```bash
# Clone and install dependencies
git clone <repo-url>
cd darkweb
python -m venv .venv
source .venv/bin/activate  # Linux/Mac
# .venv\Scripts\activate  # Windows
pip install -r requirements.txt

# Initialize database
python -c "from backend.app.database.connection import Base; from backend.app.database.connection import engine; Base.metadata.create_all(engine)"

# Configure environment
cp .env.example .env
# Edit .env with your configuration
```

## Configuration

See [.env.example](.env.example) for all available configuration options:

| Variable | Description | Default |
|----------|-------------|---------|
| `APP_NAME` | Application name | DARKWEB |
| `DEBUG` | Debug mode | false |
| `DATABASE_URL` | SQLAlchemy database URL | sqlite:///darkweb.db |
| `API_KEY` | API key for protected endpoints | - |
| `NVD_API_KEY` | NVD API key | - |
| `SMTP_HOST` | Email SMTP server | - |
| `SMTP_PORT` | Email SMTP port | 587 |
| `SLACK_WEBHOOK_URL` | Slack webhook URL | - |
| `WEBHOOK_URL` | Generic webhook URL | - |

## API Documentation

Once running, access Swagger UI at: `http://localhost:8000/docs`

### Public Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/` | Application info |
| GET | `/health` | Health check |
| GET | `/api/v1/alerts/` | List alerts (filter by status/severity) |
| GET | `/api/v1/alerts/stats` | Alert statistics |
| POST | `/api/v1/alerts/ioc-scan` | Batch IOC scan |
| POST | `/api/v1/alerts/ioc-scan/{id}` | Single IOC scan |

### Protected Endpoints (Requires X-API-Key header)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/alerts/{id}/notify` | Send alert notification |
| GET | `/api/v1/alerts/notifications/config` | Check notification channels |

## Usage

### Start the Application

```bash
uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000
```

### Manual IOC Scan

```bash
# Scan a specific intelligence record
curl -X POST "http://localhost:8000/api/v1/alerts/ioc-scan/1?risk_threshold=50"

# Batch scan analyzed records
curl -X POST "http://localhost:8000/api/v1/alerts/ioc-scan?limit=50&risk_threshold=50"
```

### Send Alert Notification

```bash
# Send via email (requires SMTP config)
curl -X POST "http://localhost:8000/api/v1/alerts/1/notify" \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -d '{"channels": ["email"], "recipients": ["alerts@example.com"]}'

# Send via Slack
curl -X POST "http://localhost:8000/api/v1/alerts/1/notify" \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -d '{"channels": ["slack"]}'
```

### Check Notification Configuration

```bash
curl -X GET "http://localhost:8000/api/v1/alerts/notifications/config" \
  -H "X-API-Key: your-api-key"
```

## Data Flow

```
Source → Ingestion → Analysis → Entity Extraction → IOC Detection → Alert Generation → Notification
```

### Entities Detected
- **IP Address**: TOR exit nodes, VPN providers, suspicious ranges
- **Domain**: Suspicious TLDs (.onion, .ru, .xyz, etc.)
- **URL**: Malicious URL patterns
- **Crypto Wallet**: Bitcoin, Ethereum addresses
- **Email**: Suspicious email domains

## Development

### Run Tests

```bash
pytest test/ -v
```

### Run All Tests

```bash
pytest test/ -v --tb=short
```

### Test Coverage

- Unit tests for IOC classification utilities
- Integration tests for full pipeline
- API endpoint tests
- Notification service tests

## Architecture

```
backend/
├── app/
│   ├── api/           # FastAPI routers
│   ├── core/          # Configuration, auth, middlewares
│   ├── database/      # SQLAlchemy models and connection
│   ├── models/        # ORM models (Alert, Threat, Intelligence, etc.)
│   ├── schemas/       # Pydantic schemas
│   ├── services/      # Business logic
│   │   ├── alerting.py      # IOC detection engine
│   │   ├── notification.py  # Notification delivery
│   │   ├── automation.py    # APScheduler integration
│   │   └── *_service.py     # Collection services
│   └── main.py      # FastAPI application
└── migrations/      # Alembic migrations
```

## Security

- **Authentication**: API key via `X-API-Key` header
- **Rate Limiting**: Configurable per-client limits
- **HTTPS**: Recommended in production (configure reverse proxy)
- **Secrets**: Store sensitive values in environment variables

## Production Deployment

1. Set `DEBUG=false`
2. Configure PostgreSQL: `DATABASE_URL=postgresql+psycopg://...`
3. Set `API_KEY` for authentication
4. Configure SMTP/Slack notifications
5. Use a production ASGI server: `uvicorn ... --workers 4`
6. Add a reverse proxy (nginx/Caddy) with HTTPS

## License

MIT License

---

**Version**: 1.1.0
**API Version**: v1