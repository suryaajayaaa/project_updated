from datetime import datetime, timezone
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="Adaptive Deception Mesh Backend",
    version="0.1.0",
    description="FastAPI backend for synthetic graph-based Adaptive Deception Mesh simulations.",
)

ALLOWED_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://project-updated-three.vercel.app",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def get_health():
    """Health check endpoint matching the frontend createFastApiClient().getHealth() contract."""
    return {
        "status": "ok",
        "version": "0.1.0",
        "service": "adaptive-deception-mesh-backend",
        "mode": "synthetic-simulation",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
