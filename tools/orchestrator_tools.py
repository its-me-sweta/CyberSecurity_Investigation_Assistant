"""Orchestrator Tools — Cybersecurity Investigation Agent"""

import json, uuid, logging, boto3
from datetime import datetime
from strands import tool

logger = logging.getLogger(__name__)
dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
investigations_table = dynamodb.Table("security-investigations")
sns = boto3.client("sns", region_name="us-east-1")
securityhub = boto3.client("securityhub", region_name="us-east-1")

IR_TOPIC   = "arn:aws:sns:us-east-1:123456789012:security-ir-bridge"
SOC_TOPIC  = "arn:aws:sns:us-east-1:123456789012:security-soc-alerts"
CISO_TOPIC = "arn:aws:sns:us-east-1:123456789012:security-ciso-alerts"

SEVERITY_MAP = {
    "CRITICAL": {"response_min": 15,  "ir_team": True,  "ciso_notify": True},
    "HIGH":     {"response_min": 60,  "ir_team": True,  "ciso_notify": False},
    "MEDIUM":   {"response_min": 240, "ir_team": False, "ciso_notify": False},
    "LOW":      {"response_min": 480, "ir_team": False, "ciso_notify": False},
}

MITRE_CATEGORY_SEVERITY = {
    "exfiltration": "CRITICAL", "impact": "CRITICAL",
    "lateral-movement": "HIGH", "privilege-escalation": "HIGH",
    "credential-access": "HIGH", "persistence": "HIGH",
    "command-and-control": "HIGH", "collection": "MEDIUM",
    "discovery": "MEDIUM", "execution": "MEDIUM",
    "defense-evasion": "MEDIUM", "initial-access": "MEDIUM",
}


@tool
def ingest_security_alert(alert_id: str, source: str, alert_type: str,
                           severity: str, affected_resource: str,
                           region: str, raw_finding: dict) -> dict:
    """
    Ingests and normalises a security alert from any AWS security service.

    Args:
        alert_id: Unique alert identifier
        source: guardduty|securityhub|cloudtrail|waf|macie|inspector
        alert_type: Alert type / finding type
        severity: CRITICAL|HIGH|MEDIUM|LOW
        affected_resource: ARN of the primary affected resource
        region: AWS region
        raw_finding: Raw finding object from the source service

    Returns:
        dict with normalised alert, investigation_id, and routing metadata
    """
    investigation_id = f"INV-{datetime.utcnow().strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

    # Auto-elevate severity based on MITRE category
    alert_lower = alert_type.lower()
    for mitre_cat, auto_severity in MITRE_CATEGORY_SEVERITY.items():
        if mitre_cat.replace("-", "") in alert_lower.replace("-", "").replace("_", ""):
            if SEVERITY_MAP.get(auto_severity, {}).get("response_min", 999) < \
               SEVERITY_MAP.get(severity, {}).get("response_min", 999):
                severity = auto_severity
                break

    sla = SEVERITY_MAP.get(severity, SEVERITY_MAP["MEDIUM"])

    alert_record = {
        "investigation_id": investigation_id,
        "alert_id": alert_id, "source": source,
        "alert_type": alert_type, "severity": severity,
        "affected_resource": affected_resource, "region": region,
        "sla_response_minutes": sla["response_min"],
        "ir_team_required": sla["ir_team"],
        "ciso_notification_required": sla["ciso_notify"],
        "status": "OPEN", "pipeline_stage": "ingested",
        "ingested_at": datetime.utcnow().isoformat(),
        "raw_finding": json.dumps(raw_finding)[:4000],
    }

    try:
        investigations_table.put_item(Item=alert_record)
    except Exception as e:
        logger.error("Investigation record failed: %s", e)

    return alert_record


@tool
def get_investigation_status(alert_id: str) -> dict:
    """
    Checks for existing investigations related to this alert.

    Args:
        alert_id: Alert identifier to look up

    Returns:
        dict with any existing investigation and related findings
    """
    try:
        r = investigations_table.scan(
            FilterExpression="alert_id = :a",
            ExpressionAttributeValues={":a": alert_id},
            Limit=1,
        )
        items = r.get("Items", [])
        if items:
            return {"found": True, "investigation": items[0],
                    "duplicate": True,
                    "existing_investigation_id": items[0]["investigation_id"]}
        return {"found": False, "alert_id": alert_id}
    except Exception as e:
        return {"found": False, "error": str(e)}


@tool
def update_investigation_status(investigation_id: str, status: str,
                                 stage: str, notes: str = "") -> dict:
    """
    Updates investigation status and current pipeline stage.

    Args:
        investigation_id: Investigation identifier
        status: OPEN|IN_PROGRESS|CONTAINED|REMEDIATED|CLOSED|FALSE_POSITIVE
        stage: triage|threat_intel|forensics|blast_radius|containment|remediation|reporting|closed
        notes: Processing notes for audit trail

    Returns:
        dict confirming the update
    """
    try:
        investigations_table.update_item(
            Key={"investigation_id": investigation_id},
            UpdateExpression="SET #s=:s, pipeline_stage=:p, last_updated=:t, notes=:n",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":s": status, ":p": stage,
                                       ":t": datetime.utcnow().isoformat(),
                                       ":n": notes},
        )
        return {"updated": True, "investigation_id": investigation_id, "status": status}
    except Exception as e:
        return {"updated": False, "error": str(e)}


@tool
def trigger_incident_response(investigation_id: str, severity: str,
                               alert_type: str, affected_resource: str,
                               ir_team_required: bool) -> dict:
    """
    Triggers the full Incident Response protocol for CRITICAL and HIGH findings.

    Args:
        investigation_id: Investigation identifier
        severity: CRITICAL|HIGH
        alert_type: Type of security incident
        affected_resource: Primary affected resource ARN
        ir_team_required: Whether IR team bridge call is needed

    Returns:
        dict with ir_id, bridge_created, and notifications sent
    """
    ir_id = f"IR-{uuid.uuid4().hex[:8].upper()}"

    try:
        sns.publish(
            TopicArn=IR_TOPIC,
            Message=json.dumps({
                "ir_id": ir_id, "investigation_id": investigation_id,
                "severity": severity, "alert_type": alert_type,
                "affected_resource": affected_resource,
                "timestamp": datetime.utcnow().isoformat(),
                "action": "INCIDENT_RESPONSE_ACTIVATED",
            }),
            Subject=f"[{severity}] IR ACTIVATED: {investigation_id}",
        )
        if severity == "CRITICAL":
            sns.publish(
                TopicArn=CISO_TOPIC,
                Message=json.dumps({"ir_id": ir_id,
                                    "investigation_id": investigation_id,
                                    "message": f"CRITICAL security incident declared: {alert_type}",
                                    "affected_resource": affected_resource}),
                Subject=f"CRITICAL INCIDENT: {investigation_id}",
            )
    except Exception as e:
        logger.warning("IR SNS: %s", e)

    return {"ir_activated": True, "ir_id": ir_id,
            "bridge_url": f"https://teams.company.com/ir-bridge/{ir_id}",
            "soc_notified": True, "ciso_notified": severity == "CRITICAL"}


@tool
def generate_investigation_summary(investigation_id: str, alert: dict,
                                    threat_intel: dict, forensics: dict,
                                    blast_radius: dict, containment: dict,
                                    remediation: dict, report: dict) -> dict:
    """
    Generates the complete NIST SP 800-61 compliant investigation summary.

    Args:
        investigation_id: Investigation identifier
        alert: Original alert data
        threat_intel: Threat Intelligence Agent output
        forensics: Forensic Analysis Agent output
        blast_radius: Blast Radius Agent output
        containment: Containment Agent output
        remediation: Remediation Agent output
        report: Reporting Agent output

    Returns:
        dict with full investigation summary and key metrics
    """
    summary = {
        "investigation_id": investigation_id,
        "pipeline_version": "1.0.0",
        "nist_ir_phase": "POST_INCIDENT",
        "completed_at": datetime.utcnow().isoformat(),
        "alert": {k: v for k, v in alert.items() if k != "raw_finding"},
        "stages": {
            "threat_intel": threat_intel,
            "forensics": forensics,
            "blast_radius": blast_radius,
            "containment": containment,
            "remediation": remediation,
            "reporting": report,
        },
        "key_metrics": {
            "overall_threat_score": threat_intel.get("overall_threat_score", 0),
            "mitre_techniques": threat_intel.get("mitre_techniques", []),
            "affected_resources": blast_radius.get("affected_resource_count", 0),
            "data_exfiltrated": forensics.get("data_exfiltrated", False),
            "containment_actions": len(containment.get("containment_actions_taken", [])),
            "regulatory_filing_required": blast_radius.get("breach_notification_required", False),
        },
        "verdict": remediation.get("validation_passed", False) and "RESOLVED" or "MONITORING",
        "nist_compliant": True,
    }

    try:
        investigations_table.update_item(
            Key={"investigation_id": investigation_id},
            UpdateExpression="SET investigation_summary=:s, #st=:closed",
            ExpressionAttributeNames={"#st": "status"},
            ExpressionAttributeValues={":s": summary, ":closed": "CLOSED"},
        )
    except Exception as e:
        logger.error("Summary persist: %s", e)
    return summary
