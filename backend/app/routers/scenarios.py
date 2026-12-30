from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from pydantic import BaseModel

from ..cloudtrail import record_event
from ..config import settings
from ..scenarios import (
    check_scenario,
    close_active_scenario,
    get_active_scenario_state,
    get_scenario_public,
    get_solution,
    list_scenarios,
    load_scenario,
    reveal_hint,
)

router = APIRouter(prefix="/api/scenarios", tags=["scenarios"])


@router.get("")
async def scenarios_list() -> dict[str, Any]:
    return {"scenarios": list_scenarios(), "active": get_active_scenario_state()}


@router.get("/active")
async def scenarios_active() -> dict[str, Any]:
    return get_active_scenario_state()


class CloseScenarioReq(BaseModel):
    resetEnv: bool = False


@router.post("/close")
async def scenarios_close(body: CloseScenarioReq = CloseScenarioReq()) -> dict[str, Any]:
    res = close_active_scenario(reset_env=body.resetEnv)
    record_event(
        event_source="simulator.local",
        event_name="CloseScenario",
        aws_region=settings.default_region,
        principal_arn=settings.root_arn,
        decision="ALLOWED",
        request_source="console",
        request_params={
            "previousScenarioId": res.get("previousScenarioId"),
            "resetEnv": body.resetEnv,
        },
    )
    return res


@router.get("/{scenario_id}")
async def scenarios_detail(scenario_id: str) -> dict[str, Any]:
    s = get_scenario_public(scenario_id)
    if not s:
        raise HTTPException(status_code=404, detail="Scenario not found")
    return s


@router.post("/{scenario_id}/load")
async def scenarios_load(scenario_id: str) -> dict[str, Any]:
    try:
        res = load_scenario(scenario_id)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    record_event(
        event_source="simulator.local",
        event_name="LoadScenario",
        aws_region=res["scenario"].get("region", settings.default_region),
        principal_arn=settings.root_arn,
        decision="ALLOWED",
        request_source="console",
        request_params={"scenarioId": scenario_id},
    )
    return res


@router.post("/{scenario_id}/check")
async def scenarios_check(scenario_id: str) -> dict[str, Any]:
    try:
        return check_scenario(scenario_id)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/{scenario_id}/hints/{objective_id}")
async def scenarios_hint(scenario_id: str, objective_id: str, index: int = 0) -> dict[str, Any]:
    try:
        return reveal_hint(scenario_id, objective_id, index)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except IndexError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.get("/{scenario_id}/solution")
async def scenarios_solution(scenario_id: str) -> dict[str, Any]:
    try:
        return get_solution(scenario_id)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
