"""FastAPI REST Layer + AgentCore Handler — Cybersecurity Investigation Agent"""

import time, uuid, json, logging
from datetime import datetime
from fastapi import FastAPI
from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from agents.orchestrator_agent import orchestrate_investigation

logging.basicConfig(level=logging.INFO)
app = FastAPI(title="Cybersecurity Investigation Agent", version="1.0.0")


class SecurityAlert(BaseModel):
    alert_id: str
    source: str
    alert_type: str
    severity: str
    affected_resource: str
    region: str = "us-east-1"
    principal_arn: Optional[str] = ""
    source_ips: Optional[List[str]] = []
    domains: Optional[List[str]] = []
    file_hashes: Optional[List[str]] = []
    api_calls: Optional[List[str]] = []
    vpc_id: Optional[str] = ""
    instance_id: Optional[str] = ""
    raw_finding: Optional[Dict[str, Any]] = {}


@app.post("/security/investigate")
async def investigate(alert: SecurityAlert):
    investigation_id = f"INV-{datetime.utcnow().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"
    payload = alert.dict()
    payload["investigation_id"] = investigation_id
    payload["received_at"] = datetime.utcnow().isoformat()
    start = time.time()
    result = orchestrate_investigation(payload)
    elapsed = round((time.time() - start) * 1000)
    return {"investigation_id": investigation_id, "alert_id": alert.alert_id,
            "status": "investigating", "processing_time_ms": elapsed, "result": result}


@app.get("/security/investigation/{investigation_id}")
async def get_investigation(investigation_id: str):
    from tools.orchestrator_tools import get_investigation_status
    return get_investigation_status(investigation_id)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "cybersecurity-investigation-agent"}


def handler(event: dict, context) -> dict:
    try:
        payload = event.get("alert", event)
        result = orchestrate_investigation(payload)
        return {"statusCode": 200, "body": json.dumps(result)}
    except Exception as e:
        return {"statusCode": 500, "body": json.dumps({"error": str(e)})}
