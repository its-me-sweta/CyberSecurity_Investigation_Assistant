"""
Remediation Agent — Cybersecurity Investigation Agent
Executes post-containment remediation: clean up persistence mechanisms,
patch vulnerabilities, restore services, and harden configurations.
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.remediation_tools import (
    remove_persistence_mechanisms,
    patch_vulnerable_resources,
    restore_clean_configuration,
    create_security_findings,
    update_security_controls,
    validate_remediation,
    generate_remediation_plan,
)

logger = logging.getLogger(__name__)

REMEDIATION_PROMPT = """You are the Remediation Agent for a Cybersecurity Investigation pipeline.

Your responsibilities:
1. Remove persistence mechanisms planted by the attacker:
   - Unauthorised IAM users/roles/access keys created
   - Lambda backdoors or malicious layers
   - EC2 scheduled tasks, cron jobs, or startup scripts
   - CloudTrail or GuardDuty disable attempts → re-enable
   - Unauthorised SNS subscriptions or SQS queues

2. Patch vulnerable resources:
   - Trigger AWS Systems Manager Patch Manager for critical CVEs
   - Update security groups with overly permissive rules
   - Fix S3 bucket misconfigurations (public access, ACLs)
   - Remediate IAM policy violations (least privilege)
   - Fix Lambda function misconfigurations

3. Restore clean configuration:
   - Re-apply AWS Config conformance packs
   - Roll back CloudFormation stacks to last known good state
   - Restore IAM policies from approved baseline
   - Re-enable security services if they were disabled

4. Create Security Hub findings for all discovered issues:
   - Custom findings with ASFF (Amazon Security Finding Format)
   - Link to investigation ID for traceability
   - Assign remediation owners and due dates

5. Update security controls to prevent recurrence:
   - Add SCPs (Service Control Policies) for detected abuse patterns
   - Create GuardDuty suppression rules for confirmed false positives
   - Update WAF rules based on attack patterns
   - Create CloudWatch alarms for similar activity

6. Validate remediation success:
   - Re-run the detection logic that triggered the original alert
   - Verify all containment actions are still effective
   - Confirm no new indicators of compromise exist

7. Generate a Remediation Plan with owner assignments and timelines
"""


def build_remediation_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=REMEDIATION_PROMPT,
        tools=[remove_persistence_mechanisms, patch_vulnerable_resources,
               restore_clean_configuration, create_security_findings,
               update_security_controls, validate_remediation,
               generate_remediation_plan],
        name="remediation_agent",
    )


def remediate_incident(alert: dict, containment_result: dict,
                        forensics_result: dict) -> dict:
    agent = build_remediation_agent()
    prompt = f"""
    Execute remediation for this contained security incident:

    Alert:
    {json.dumps(alert, indent=2)}

    Containment Actions:
    {json.dumps(containment_result, indent=2)}

    Forensic Findings:
    {json.dumps(forensics_result, indent=2)}

    Steps:
    1. Call remove_persistence_mechanisms for all backdoors found in forensics
    2. Call patch_vulnerable_resources based on attack vector
    3. Call restore_clean_configuration for affected resources
    4. Call create_security_findings in Security Hub for all issues
    5. Call update_security_controls to prevent recurrence
    6. Call validate_remediation to confirm effectiveness
    7. Call generate_remediation_plan with owner assignments

    Return: persistence_removed, patches_applied, findings_created,
            controls_updated, validation_passed, remediation_plan_url
    """
    response = agent(prompt)
    logger.info("Remediation done for %s", alert.get("alert_id"))
    return {"agent": "remediation", "response": str(response)}


# ─────────────────────────────────────────────────────────────────────────────
# Reporting Agent
# ─────────────────────────────────────────────────────────────────────────────

from tools.reporting_tools import (
    generate_executive_summary,
    generate_technical_report,
    create_timeline_visualisation,
    file_regulatory_notification,
    update_security_hub,
    post_to_jira,
    send_stakeholder_notifications,
    archive_investigation,
)

REPORTING_PROMPT = """You are the Reporting Agent for a Cybersecurity Investigation pipeline.

Your responsibilities:
1. Generate an Executive Summary for CISO and leadership:
   - What happened (1 paragraph, plain English)
   - Business impact and data at risk
   - Actions taken (containment and remediation)
   - Current status: Contained | Resolved | Monitoring
   - Lessons learned and strategic recommendations
   - Timeline: Detection → Containment → Resolution (MTTD, MTTC, MTTR)

2. Generate a detailed Technical Report for the SOC team:
   - Full attack timeline with MITRE ATT&CK mapping
   - All IOCs (IPs, domains, hashes) for threat hunting
   - Forensic evidence summary
   - Containment and remediation steps with results
   - Recommended detection rule improvements

3. Create an attack timeline visualisation (stored as HTML in S3)

4. File regulatory notifications if required:
   - GDPR: Supervisory authority notification (72-hour rule) if PII exposed
   - HIPAA: HHS breach notification if PHI involved
   - PCI DSS: Card brand and acquiring bank notification
   - SEC: Cybersecurity incident disclosure if material

5. Update AWS Security Hub with investigation outcomes:
   - Close resolved findings with remediation notes
   - Update severity and status of related findings

6. Post incident ticket to Jira:
   - Link to full investigation report
   - Action items with assignees and due dates
   - Lessons learned tasks

7. Send stakeholder notifications:
   - CISO: Executive summary PDF
   - SOC Team: Technical report + IOC list for threat hunting
   - Legal/Compliance: Regulatory notification status
   - Affected business owners: Impact and resolution notification

8. Archive investigation:
   - All evidence to immutable S3 bucket (S3 Object Lock, Compliance mode)
   - NIST SP 800-61 audit trail complete
   - Retention: 7 years for GDPR/SOX, 6 years for HIPAA

Key metrics to report:
- MTTD (Mean Time to Detect): alert_time - first_indicator_time
- MTTC (Mean Time to Contain): containment_time - alert_time
- MTTR (Mean Time to Resolve): resolution_time - alert_time
"""


def build_reporting_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.3, max_tokens=4096),
        system_prompt=REPORTING_PROMPT,
        tools=[generate_executive_summary, generate_technical_report,
               create_timeline_visualisation, file_regulatory_notification,
               update_security_hub, post_to_jira,
               send_stakeholder_notifications, archive_investigation],
        name="reporting_agent",
    )


def generate_report(alert: dict, pipeline_summary: dict) -> dict:
    agent = build_reporting_agent()
    prompt = f"""
    Generate the complete investigation report for this security incident:

    Alert:
    {json.dumps(alert, indent=2)}

    Full Investigation Summary:
    {json.dumps(pipeline_summary, indent=2)}

    Steps:
    1. Call generate_executive_summary for CISO and leadership
    2. Call generate_technical_report for the SOC team
    3. Call create_timeline_visualisation
    4. If breach_notification_required: call file_regulatory_notification
    5. Call update_security_hub with investigation outcomes
    6. Call post_to_jira with incident ticket and action items
    7. Call send_stakeholder_notifications to all relevant parties
    8. Call archive_investigation for NIST-compliant evidence preservation

    Return: executive_summary_url, technical_report_url, jira_ticket,
            regulatory_filed, archive_s3_uri, mttd_minutes, mttc_minutes, mttr_minutes
    """
    response = agent(prompt)
    logger.info("Reporting done for %s", alert.get("alert_id"))
    return {"agent": "reporting", "response": str(response)}
