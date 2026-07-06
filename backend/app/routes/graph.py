from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.dependencies import AppContext, get_context
from app.schemas.api import (
    ActorProfileResponse,
    AttackMappingRequest,
    AttackMappingResponse,
    VulnerabilityContextResponse,
)

router = APIRouter(prefix="/api/graph", tags=["graph"])


@router.get("/actors/{actor_id}", response_model=ActorProfileResponse)
def get_actor(actor_id: str, ctx: AppContext = Depends(get_context)) -> ActorProfileResponse:
    result = ctx.graph_store.get_actor_profile(actor_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Actor '{actor_id}' not found")
    return ActorProfileResponse(**result)


@router.get("/vulnerabilities/{cve_id}", response_model=VulnerabilityContextResponse)
def get_vulnerability(cve_id: str, ctx: AppContext = Depends(get_context)) -> VulnerabilityContextResponse:
    result = ctx.graph_store.get_vulnerability_context(cve_id.upper())
    if not result:
        raise HTTPException(status_code=404, detail=f"CVE '{cve_id}' not found")
    return VulnerabilityContextResponse(**result)


@router.post("/attack-mapping", response_model=AttackMappingResponse)
def map_attack(request: AttackMappingRequest, ctx: AppContext = Depends(get_context)) -> AttackMappingResponse:
    matches = ctx.graph_store.map_techniques_to_actors(request.observed_technique_ids)
    return AttackMappingResponse(
        observed_technique_ids=request.observed_technique_ids,
        ranked_matches=matches,
    )
