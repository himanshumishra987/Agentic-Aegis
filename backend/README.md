# Agentic Aegis — Backend Security Gateway

**Owner:** Shreyash Sharma (`feature/backend-gateway`)

## Setup (Python 3.12.x on Windows)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
```

*(Optional — when integrating `ai-engine` on `develop`):*
```powershell
.\.venv\Scripts\python.exe -m pip install -e ..\ai-engine
```

## Database Migrations & Dev Seeding

```powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -c "from pathlib import Path; from sqlalchemy.orm import Session; from app.core.config import get_settings; from app.core.database import engine; from app.db.seed import seed_database, seed_mock_assets; cfg=get_settings(); seed_mock_assets(sandbox_root=Path(cfg.sandbox_root), mock_corp_db_path=Path(cfg.mock_corp_db_path)); s=Session(bind=engine); seed_database(s); s.close()"
```

Default dev dashboard users (`admin` / `AdminAegis!2026`, `operator` / `OperAegis!2026`, `viewer` / `ViewAegis!2026`) can be overridden via `AEGIS_DEV_ADMIN_PASSWORD`, `AEGIS_DEV_OPERATOR_PASSWORD`, and `AEGIS_DEV_VIEWER_PASSWORD`.

## Run Server

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

- Health check: `GET http://127.0.0.1:8000/health`
- Swagger UI: `http://127.0.0.1:8000/docs`

## Run Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -o faulthandler_timeout=10
```
