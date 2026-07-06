from __future__ import annotations

from fastapi import APIRouter, Depends

from app.dependencies import AppContext, get_context
from app.schemas.api import QueryRequest, QueryResponse

router = APIRouter(prefix="/api/query", tags=["query"])


@router.post("", response_model=QueryResponse)
def run_query(request: QueryRequest, ctx: AppContext = Depends(get_context)) -> QueryResponse:
    result = ctx.workflow.invoke({"query": request.query})

    return QueryResponse(
        query=request.query,
        intent=result.get("intent", "general_qa"),
        entities={
            "cve_ids": result.get("cve_ids", []),
            "technique_ids": result.get("technique_ids", []),
            "actor_ids": result.get("actor_ids", []),
            "indicator_values": result.get("indicator_values", []),
        },
        vector_hits=result.get("vector_hits", []),
        graph_context=result.get("graph_context", {}),
        answer=result.get("answer", ""),
    )
