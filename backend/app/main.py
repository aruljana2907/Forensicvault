import sys
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.database.database import Base, engine
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.custody import CustodyEvent
from app.models.merkle_anchor import MerkleAnchor
from app.api.cases import router as cases_router
from app.api.evidence import router as evidence_router
from app.api.custody import router as custody_router
from app.api.blockchain import router as blockchain_router
from app.api.operations import router as operations_router

# Create database tables
Base.metadata.create_all(bind=engine)


# Create FastAPI application
app = FastAPI(
    title="ForensicVault API",
    description="Unified Digital Forensics and Cryptographic Evidence Platform",
    version="0.1.0"
)

from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_UPLOAD_SIZE = 500 * 1024 * 1024  # 500 MB

UPLOAD_ENDPOINTS = (
    "evidence-from-upload",
    "upload-disk-image",
    "upload-file-to-erase",
    "create-demo-drive-with-payload",
    "analyze-tamper",
)

@app.middleware("http")
async def limit_upload_size(request: Request, call_next):
    if request.method == "POST" and any(ep in request.url.path for ep in UPLOAD_ENDPOINTS):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > MAX_UPLOAD_SIZE:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"File size exceeds maximum allowed limit of {MAX_UPLOAD_SIZE // (1024*1024)}MB"}
                    )
            except ValueError:
                pass
    return await call_next(request)




# ---------------------------------------------------------
# ROOT ENDPOINT
# ---------------------------------------------------------

@app.get("/")
def root():
    return {
        "project": "ForensicVault",
        "status": "online"
    }


# ---------------------------------------------------------
# HEALTH CHECK
# ---------------------------------------------------------

@app.get("/health")
def health():
    return {
        "status": "healthy"
    }


# ---------------------------------------------------------
# CASE ROUTES
# ---------------------------------------------------------

app.include_router(cases_router)
# ---------------------------------------------------------
# EVIDENCE ROUTES
# ---------------------------------------------------------

app.include_router(evidence_router)
app.include_router(custody_router)
app.include_router(blockchain_router)
app.include_router(operations_router)

# ---------------------------------------------------------
# STATIC FILE ROUTES (TAMPER ANALYSIS OUTPUTS)
# ---------------------------------------------------------
from fastapi.staticfiles import StaticFiles

TAMPER_OUTPUTS_DIR = PROJECT_ROOT / "storage" / "tamper_analysis" / "outputs"
TAMPER_OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)

# Mount for both direct requests and Vite-proxied requests (/api -> /)
app.mount("/static/tamper_outputs", StaticFiles(directory=str(TAMPER_OUTPUTS_DIR)), name="tamper_outputs")
app.mount("/api/static/tamper_outputs", StaticFiles(directory=str(TAMPER_OUTPUTS_DIR)), name="api_tamper_outputs")
