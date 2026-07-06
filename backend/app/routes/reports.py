from __future__ import annotations

from fastapi import APIRouter, Depends

from app.dependencies import AppContext, get_context
from app.schemas.api import ReportRequest, ReportResponse

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.post("/generate", response_model=ReportResponse)
def generate_report(request: ReportRequest, ctx: AppContext = Depends(get_context)) -> ReportResponse:
    # Force report_generation intent regardless of phrasing, since this
    # endpoint's whole purpose is producing the structured report.
    result = ctx.workflow.invoke({"query": f"Generate a report about: {request.topic}"})

    return ReportResponse(
        topic=request.topic,
        report_markdown=result.get("report_markdown", ""),
        sources={
            "entities": {
                "cve_ids": result.get("cve_ids", []),
                "technique_ids": result.get("technique_ids", []),
                "actor_ids": result.get("actor_ids", []),
            },
            "vector_hits": result.get("vector_hits", []),
            "graph_context": result.get("graph_context", {}),
        },
    )
