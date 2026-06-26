"""
Threat Intelligence Agent — Cybersecurity Investigation Agent
Enriches IOCs against threat intel feeds, MITRE ATT&CK mapping,
reputation scores, and historical threat actor profiling.
"""

import json, logging
from strands import Agent
from strands.models import BedrockModel
from tools.threat_intel_tools import (
    enrich_ip_reputation,
    lookup_domain_intel,
    check_file_hash,
    map_to_mitre_attack,
    query_threat_actor_db,
    correlate_iocs,
    generate_intel_report,
)

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are the Threat Intelligence Agent for a Cybersecurity Investigation pipeline.

Your responsibilities:
1. Enrich IP addresses against multiple threat intelligence feeds:
   - VirusTotal, AbuseIPDB, Shodan, AlienVault OTX
   - AWS GuardDuty threat intel lists
   - Internal blacklists and watchlists in DynamoDB
   - Return: threat_score (0-100), categories, ASN, geo, known_malicious (bool)

2. Look up domain/URL reputation:
   - Passive DNS resolution history
   - Domain age, registrar, WHOIS data
   - Malware distribution, phishing, C2 association
   - DGA (Domain Generation Algorithm) probability score

3. Check file hashes (MD5/SHA1/SHA256) against:
   - VirusTotal multi-AV scan results
   - Malware family classification
   - First/last seen dates

4. Map observed TTPs to MITRE ATT&CK framework:
   - Identify technique IDs (T1xxx)
   - Map to tactics (Initial Access, Execution, Persistence, etc.)
   - Cross-reference with known threat actor playbooks

5. Query threat actor database for attribution:
   - Identify likely threat actor group based on TTPs and IOCs
   - Retrieve actor profile: motivation, targets, tools, infrastructure

6. Correlate IOCs across current and historical investigations:
   - Check if the same IPs/domains/hashes appeared in previous incidents
   - Identify campaign-level patterns

7. Generate structured Threat Intelligence Report

IOC severity scoring:
- 0-30:  LOW — reputation concern, monitor
- 31-60: MEDIUM — suspicious, investigate
- 61-80: HIGH — known malicious infrastructure
- 81-100: CRITICAL — active threat actor / APT infrastructure
"""


def build_threat_intel_agent() -> Agent:
    return Agent(
        model=BedrockModel(model_id="us.amazon.nova-pro-v1:0", region_name="us-east-1",
                           temperature=0.0, max_tokens=2048),
        system_prompt=SYSTEM_PROMPT,
        tools=[enrich_ip_reputation, lookup_domain_intel, check_file_hash,
               map_to_mitre_attack, query_threat_actor_db, correlate_iocs,
               generate_intel_report],
        name="threat_intel_agent",
    )


def investigate_threat_intel(alert: dict) -> dict:
    agent = build_threat_intel_agent()
    prompt = f"""
    Enrich all IOCs in this security alert with threat intelligence:

    Alert:
    {json.dumps(alert, indent=2)}

    Steps:
    1. For each IP address in the alert: call enrich_ip_reputation
    2. For each domain/URL: call lookup_domain_intel
    3. For each file hash: call check_file_hash
    4. Call map_to_mitre_attack with the observed TTPs
    5. Call query_threat_actor_db for attribution
    6. Call correlate_iocs to check cross-investigation matches
    7. Call generate_intel_report with all enrichment data

    Return: ioc_scores, mitre_techniques, threat_actor, campaign_id, overall_threat_score
    """
    response = agent(prompt)
    logger.info("Threat intel done for %s", alert.get("alert_id"))
    return {"agent": "threat_intel", "response": str(response)}
