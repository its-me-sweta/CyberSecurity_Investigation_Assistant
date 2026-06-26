"""
Forensic Analysis Agent — Cybersecurity Investigation Agent
Performs deep forensic analysis of CloudTrail events, VPC Flow Logs,
process execution, memory artifacts, and timeline reconstruction.
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.forensics_tools import (
    analyse_cloudtrail_events,
    analyse_vpc_flow_logs,
    inspect_iam_activity,
    reconstruct_attack_timeline,
    extract_process_artifacts,
    analyse_network_traffic,
    generate_forensic_report,
)

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are the Forensic Analysis Agent for a Cybersecurity Investigation pipeline.

Your responsibilities:
1. Analyse CloudTrail events around the incident window:
   - Filter by the affected principal (IAM user/role/service)
   - Identify unusual API calls (CreateUser, AttachPolicy, GetSecretValue, etc.)
   - Detect data access patterns (ListBuckets, GetObject mass download)
   - Flag out-of-hours activity and geographic anomalies
   - Look back 72 hours before the alert for early-stage activity

2. Analyse VPC Flow Logs for network forensics:
   - Identify connections to known malicious IPs
   - Detect port scanning (sequential port access)
   - Find large outbound data transfers (potential exfiltration)
   - Identify lateral movement (internal east-west traffic anomalies)
   - Flag traffic to unusual countries or ASNs

3. Inspect IAM activity for privilege escalation:
   - Policy attachments and role assumption chains
   - New access key creation
   - Permission boundary modifications
   - Cross-account access patterns
   - Service role abuse

4. Reconstruct the attack timeline:
   - Create a chronological sequence of events
   - Identify patient zero (first compromised resource)
   - Map the kill chain: Initial Access → Execution → Persistence → Exfiltration

5. Extract process and system artifacts (via SSM if host agent available):
   - Running processes at time of incident
   - Scheduled tasks or cron jobs (persistence mechanisms)
   - Network connections open at time of alert
   - Recently modified files

6. Analyse network traffic patterns from Flow Logs and WAF:
   - Request rate anomalies (DDoS, scraping)
   - SQL injection / XSS patterns in WAF logs
   - API abuse patterns

7. Generate a comprehensive Forensic Report with timeline and evidence

Evidence chain-of-custody: all forensic artifacts stored to S3 with SHA256 checksums.
"""


def build_forensics_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=3072),
        system_prompt=SYSTEM_PROMPT,
        tools=[analyse_cloudtrail_events, analyse_vpc_flow_logs, inspect_iam_activity,
               reconstruct_attack_timeline, extract_process_artifacts,
               analyse_network_traffic, generate_forensic_report],
        name="forensic_analysis_agent",
    )


def run_forensics(alert: dict, threat_intel_result: dict) -> dict:
    agent = build_forensics_agent()
    prompt = f"""
    Perform deep forensic analysis for this security incident:

    Alert:
    {json.dumps(alert, indent=2)}

    Threat Intelligence:
    {json.dumps(threat_intel_result, indent=2)}

    Steps:
    1. Call analyse_cloudtrail_events for the affected principal (72h lookback)
    2. Call analyse_vpc_flow_logs for the affected instance/VPC
    3. Call inspect_iam_activity for privilege escalation indicators
    4. Call reconstruct_attack_timeline with all events collected
    5. If host_agent_available: call extract_process_artifacts
    6. Call analyse_network_traffic for exfiltration and lateral movement
    7. Call generate_forensic_report with timeline and evidence chain

    Return: attack_timeline, patient_zero, kill_chain_stage,
            data_exfiltrated, lateral_movement_detected, evidence_s3_uri
    """
    response = agent(prompt)
    logger.info("Forensics done for %s", alert.get("alert_id"))
    return {"agent": "forensics", "response": str(response)}
