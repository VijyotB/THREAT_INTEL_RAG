from __future__ import annotations

from fastapi import APIRouter, Depends

from app.dependencies import AppContext, backend_labels, get_context
from app.schemas.api import HealthResponse

router = APIRouter(tags=["health"])


@router.get("/api/health", response_model=HealthResponse)
def health(ctx: AppContext = Depends(get_context)) -> HealthResponse:
    labels = backend_labels()
    return HealthResponse(
        status="ok",
        graph_backend=labels["graph_backend"],
        embedder_backend=labels["embedder_backend"],
        llm_backend=labels["llm_backend"],
        graph_stats=ctx.graph_store.graph_stats(),
    )
