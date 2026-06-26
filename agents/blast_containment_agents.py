"""
Blast Radius Agent — Cybersecurity Investigation Agent
Maps the full impact of a security incident: affected resources,
data exposure risk, downstream dependencies, and business impact.
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.blast_radius_tools import (
    enumerate_affected_resources,
    assess_data_exposure,
    map_lateral_movement_paths,
    calculate_business_impact,
    identify_at_risk_accounts,
    generate_blast_radius_report,
)

logger = logging.getLogger(__name__)

BLAST_RADIUS_PROMPT = """You are the Blast Radius Agent for a Cybersecurity Investigation pipeline.

Your responsibilities:
1. Enumerate all affected resources:
   - Directly compromised: the primary resource in the alert
   - Potentially compromised: resources the attacker accessed
   - At-risk: resources reachable from compromised accounts/instances
   - Enumerate: EC2, RDS, S3, Lambda, ECS, EKS, IAM entities

2. Assess data exposure risk:
   - Which S3 buckets were accessed? Were they public? Any PII/PHI/PCI data?
   - Secrets Manager / Parameter Store: were secrets accessed?
   - RDS queries: were database records accessed or modified?
   - Macie findings: any sensitive data classification alerts?

3. Map lateral movement paths:
   - Which IAM roles could the attacker assume from the compromised principal?
   - Which VPC peers or Transit Gateway routes are reachable?
   - Service-to-service trust: Lambda → RDS, ECS → Secrets Manager chains

4. Calculate business impact:
   - Revenue-generating services affected?
   - Customer data at risk? Estimated affected records count?
   - Regulatory breach reporting requirements (GDPR 72h, HIPAA, PCI DSS)?
   - SLA impact: any contractual obligations at risk?

5. Identify at-risk accounts and principals:
   - All IAM users/roles in the blast radius
   - Cross-account roles that could be pivoted to
   - External principals with trust relationships

6. Generate Blast Radius Report with severity map and recommended scope

Regulatory triggers:
- PII exposed > 500 records: GDPR breach notification required (72h)
- PHI data: HIPAA breach notification required
- PCI data: Immediate PCI DSS incident response required
"""


def build_blast_radius_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=BLAST_RADIUS_PROMPT,
        tools=[enumerate_affected_resources, assess_data_exposure,
               map_lateral_movement_paths, calculate_business_impact,
               identify_at_risk_accounts, generate_blast_radius_report],
        name="blast_radius_agent",
    )


def assess_blast_radius(alert: dict, forensics_result: dict) -> dict:
    agent = build_blast_radius_agent()
    prompt = f"""
    Map the full blast radius of this security incident:

    Alert:
    {json.dumps(alert, indent=2)}

    Forensic Analysis:
    {json.dumps(forensics_result, indent=2)}

    Steps:
    1. Call enumerate_affected_resources with the compromised principal and region
    2. Call assess_data_exposure for S3, Secrets, RDS, and Macie findings
    3. Call map_lateral_movement_paths from the compromised account/instance
    4. Call calculate_business_impact based on affected services
    5. Call identify_at_risk_accounts across the blast radius
    6. Call generate_blast_radius_report with full scope assessment

    Return: affected_resource_count, data_types_exposed, regulatory_triggers,
            business_impact_rating, at_risk_accounts, breach_notification_required
    """
    response = agent(prompt)
    logger.info("Blast radius done for %s", alert.get("alert_id"))
    return {"agent": "blast_radius", "response": str(response)}


# ─────────────────────────────────────────────────────────────────────────────
# Containment Agent
# ─────────────────────────────────────────────────────────────────────────────

from tools.containment_tools import (
    isolate_ec2_instance,
    revoke_iam_credentials,
    block_ip_in_nacl,
    quarantine_s3_bucket,
    disable_compromised_user,
    rotate_all_secrets,
    snapshot_forensic_evidence,
    notify_containment_actions,
)

CONTAINMENT_PROMPT = """You are the Containment Agent for a Cybersecurity Investigation pipeline.

Your responsibilities:
1. Isolate compromised EC2 instances:
   - Apply a restrictive security group (deny all inbound/outbound except SSM)
   - Detach from Auto Scaling Group to prevent replacement
   - Preserve the instance for forensic analysis (do NOT terminate)
   - Take an EBS snapshot before any isolation for evidence preservation

2. Revoke compromised IAM credentials:
   - Deactivate IAM access keys (NOT delete — preserves audit trail)
   - Revoke active sessions using IAM policy injection (DenyAll condition)
   - Invalidate STS tokens for assumed roles

3. Block malicious IPs at the network level:
   - Add DENY rules to VPC Network ACLs (NACLs)
   - Update WAF IP block lists
   - Push to GuardDuty threat intel custom list

4. Quarantine S3 buckets if data exfiltration detected:
   - Remove public access (if public)
   - Apply bucket policy to deny all access except security-investigation role
   - Enable S3 Object Lock for forensic preservation

5. Disable compromised IAM users:
   - Console access: disable login profile
   - Programmatic access: deactivate all access keys
   - Group memberships: remove from all groups (suspend, not delete)

6. Rotate all secrets accessible by the compromised principal:
   - Secrets Manager: trigger immediate rotation
   - RDS passwords: rotate via Secrets Manager
   - API keys: identify and invalidate through application teams

7. Snapshot forensic evidence:
   - EBS volumes of affected instances → forensic S3 bucket
   - CloudTrail logs for the incident window → evidence archive
   - VPC Flow Logs → evidence archive

8. Send containment action notification to SOC and CISO

SAFETY RULES — NEVER:
- Terminate EC2 instances (preserves forensic evidence)
- Delete IAM users or roles (preserves audit trail)
- Remove S3 objects (preserves evidence)
- Take actions that would cause additional business disruption beyond what's necessary

Always log every action with: timestamp, actor (SYSTEM), resource, action, justification
"""


def build_containment_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=CONTAINMENT_PROMPT,
        tools=[isolate_ec2_instance, revoke_iam_credentials, block_ip_in_nacl,
               quarantine_s3_bucket, disable_compromised_user, rotate_all_secrets,
               snapshot_forensic_evidence, notify_containment_actions],
        name="containment_agent",
    )


def contain_threat(alert: dict, blast_radius: dict, threat_intel: dict) -> dict:
    agent = build_containment_agent()
    prompt = f"""
    Execute containment actions for this security incident:

    Alert:
    {json.dumps(alert, indent=2)}

    Blast Radius:
    {json.dumps(blast_radius, indent=2)}

    Threat Intelligence:
    {json.dumps(threat_intel, indent=2)}

    Steps:
    1. Call snapshot_forensic_evidence FIRST (preserve before any changes)
    2. If EC2 instance compromised: call isolate_ec2_instance
    3. Call revoke_iam_credentials for the compromised principal
    4. For each malicious IP in threat intel: call block_ip_in_nacl
    5. If S3 data exfiltration detected: call quarantine_s3_bucket
    6. If IAM user compromised: call disable_compromised_user
    7. Call rotate_all_secrets for secrets in the blast radius
    8. Call notify_containment_actions to brief SOC and CISO

    Return: containment_actions_taken, resources_isolated, credentials_revoked,
            ips_blocked, evidence_preserved, ciso_notified
    """
    response = agent(prompt)
    logger.info("Containment done for %s", alert.get("alert_id"))
    return {"agent": "containment", "response": str(response)}
