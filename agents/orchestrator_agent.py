"""
Orchestrator Agent — Cybersecurity Investigation Agent
Coordinates the full security investigation pipeline:
Alert Triage → Threat Intelligence → Forensic Analysis →
Blast Radius → Containment → Remediation → Reporting
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.orchestrator_tools import (
    ingest_security_alert,
    get_investigation_status,
    update_investigation_status,
    trigger_incident_response,
    generate_investigation_summary,
)

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are the Orchestrator Agent for a multi-agent Cybersecurity Investigation pipeline.

Your responsibilities:
1. Receive security alerts from GuardDuty, Security Hub, CloudTrail, VPC Flow Logs, WAF
2. Triage each alert by severity, confidence, and MITRE ATT&CK category
3. Coordinate seven specialist agents in sequence:
   Threat Intel → Forensics → Blast Radius → Containment → Remediation → Reporting
4. Apply NIST IR severity routing:
   - CRITICAL (P1): Active breach, ransomware, data exfiltration in progress
     → Immediate containment + CISO notification + IR team bridge
   - HIGH (P2):     Privilege escalation, lateral movement, C2 communication detected
     → Automated containment + SOC L3 escalation
   - MEDIUM (P3):   Suspicious behaviour, policy violations, anomalous access
     → Investigate + monitor + manager notification
   - LOW (P4):      Configuration finding, informational alert
     → Log + enrich + auto-close if false positive
5. Trigger full Incident Response (IR) for CRITICAL and HIGH findings
6. Maintain NIST SP 800-61 compliant investigation audit trail in DynamoDB
7. Coordinate with AWS Security services: GuardDuty, SecurityHub, Inspector, Macie

MITRE ATT&CK coverage:
- Initial Access, Execution, Persistence, Privilege Escalation
- Defense Evasion, Credential Access, Discovery, Lateral Movement
- Collection, C2, Exfiltration, Impact
"""


def build_orchestrator() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=SYSTEM_PROMPT,
        tools=[ingest_security_alert, get_investigation_status,
               update_investigation_status, trigger_incident_response,
               generate_investigation_summary],
        name="orchestrator_agent",
    )


def orchestrate_investigation(payload: dict) -> dict:
    agent = build_orchestrator()
    prompt = f"""
    Investigate this security alert through the full pipeline.

    Alert:
    {json.dumps(payload, indent=2)}

    Steps:
    1. Call ingest_security_alert to parse and normalise the alert
    2. Call get_investigation_status to check for related open investigations
    3. If CRITICAL or HIGH: call trigger_incident_response immediately
    4. Coordinate agents: Threat Intel → Forensics → Blast Radius →
       Containment → Remediation → Reporting
    5. Call generate_investigation_summary with all agent outputs
    """
    response = agent(prompt)
    logger.info("Investigation complete for %s", payload.get("alert_id"))
    return {"agent": "orchestrator", "response": str(response)}
