import os

from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.api.evidence import router as evidence_router
from app.api.evidence_analysis import router as analysis_router
from app.api.auth import router as auth_router
from app.api.threat_correlation import router as correlation_router
from app.api.threat_intelligence import router as intelligence_router


# Application environment
APP_ENV = os.getenv(
    "CYBERTRACE_ENV", "development"
).strip().lower()


if APP_ENV not in ("development", "production"):
    raise RuntimeError("Invalid CYBERTRACE_ENV configuration.")


# Local development and PWA preview origins
LOCAL_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]


# Additional frontend origins supplied through environment variables
CONFIGURED_ORIGINS = [
    origin.strip().rstrip("/")
    for origin in os.getenv(
        "CYBERTRACE_ALLOWED_ORIGINS", ""
    ).split(",")
    if origin.strip()
]


# Production must explicitly configure trusted HTTPS origins
if APP_ENV == "production":
    if not CONFIGURED_ORIGINS:
        raise RuntimeError(
            "CYBERTRACE_ALLOWED_ORIGINS must be configured "
            "in production."
        )

    if any(
        not origin.startswith("https://") or "*" in origin
        for origin in CONFIGURED_ORIGINS
    ):
        raise RuntimeError(
            "Production CORS origins must use HTTPS "
            "and must not contain wildcards."
        )

    from urllib.parse import urlsplit

    for origin in CONFIGURED_ORIGINS:
        parsed = urlsplit(origin)

        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError(
                "Production CORS entries must be HTTPS origins only."
            )

    ALLOWED_ORIGINS = CONFIGURED_ORIGINS

else:
    ALLOWED_ORIGINS = list(
        dict.fromkeys(
            LOCAL_ORIGINS + CONFIGURED_ORIGINS
        )
    )


app = FastAPI(
    title="CyberTrace API",
    description=(
        "AI-Powered Scam Prevention and "
        "Threat Intelligence Platform"
    ),
    version="0.1.0",
    docs_url=None if APP_ENV == "production" else "/docs",
    redoc_url=None if APP_ENV == "production" else "/redoc",
    openapi_url=None if APP_ENV == "production" else "/openapi.json",
)


# CYBERTRACE PRODUCTION SECURITY V1

from app.core.request_security import RequestSecurityMiddleware

app.add_middleware(
    RequestSecurityMiddleware,
    production=APP_ENV == "production",
)

# Cross-origin access configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Existing CyberTrace API routes
app.include_router(auth_router)
app.include_router(evidence_router)
app.include_router(analysis_router)
app.include_router(correlation_router)


# Real threat intelligence API
app.include_router(intelligence_router)


@app.get("/")
def root():
    return {
        "name": "CyberTrace",
        "status": "online",
        "message": "CyberTrace API is running",
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "CyberTrace Backend",
    }


# Database diagnostics are available only outside production
if APP_ENV != "production":

    @app.get("/db-test")
    def database_test(db: Session = Depends(get_db)):
        result = db.execute(
            text("SELECT current_database()")
        )

        return {
            "status": "connected",
            "database": result.scalar(),
        }

from app.api.ai_assistant import router as assistant_router
app.include_router(assistant_router)

from app.api.screenshot_ocr import router as screenshot_router
app.include_router(screenshot_router)


from app.api.file_analysis import router as file_router
app.include_router(file_router)
