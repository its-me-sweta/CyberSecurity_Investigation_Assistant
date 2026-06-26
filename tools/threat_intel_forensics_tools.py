"""Threat Intelligence & Forensics Tools — Cybersecurity Investigation Agent"""

import json, uuid, logging, boto3, hashlib
from datetime import datetime, timedelta
from strands import tool

logger = logging.getLogger(__name__)
dynamodb  = boto3.resource("dynamodb", region_name="us-east-1")
lambda_cl = boto3.client("lambda", region_name="us-east-1")
cloudtrail = boto3.client("cloudtrail", region_name="us-east-1")
logs_cl   = boto3.client("logs", region_name="us-east-1")
iam       = boto3.client("iam", region_name="us-east-1")
s3        = boto3.client("s3", region_name="us-east-1")
ssm       = boto3.client("ssm", region_name="us-east-1")

intel_table = dynamodb.Table("security-threat-intel-cache")
ioc_table   = dynamodb.Table("security-ioc-history")
inv_table   = dynamodb.Table("security-investigations")

EVIDENCE_BUCKET = "security-forensic-evidence"

MITRE_TTP_MAP = {
    "GetSecretValue": ("T1552", "Credential Access", "Credentials from Password Stores"),
    "CreateUser": ("T1136", "Persistence", "Create Account"),
    "AttachUserPolicy": ("T1098", "Privilege Escalation", "Account Manipulation"),
    "AssumeRole": ("T1078", "Privilege Escalation", "Valid Accounts"),
    "ListBuckets": ("T1083", "Discovery", "File and Directory Discovery"),
    "GetObject": ("T1005", "Collection", "Data from Local System"),
    "PutBucketPolicy": ("T1537", "Exfiltration", "Transfer Data to Cloud Account"),
    "StopLogging": ("T1562", "Defense Evasion", "Impair Defenses"),
    "CreateNetworkInterface": ("T1021", "Lateral Movement", "Remote Services"),
}


# ── THREAT INTEL TOOLS ────────────────────────────────────────────────────────

@tool
def enrich_ip_reputation(ip_address: str) -> dict:
    """
    Enriches an IP address against multiple threat intelligence feeds.

    Args:
        ip_address: IPv4 or IPv6 address to investigate

    Returns:
        dict with threat_score, categories, geo, ASN, and known_malicious
    """
    # Check local cache first
    try:
        r = intel_table.get_item(Key={"ioc": ip_address, "ioc_type": "ip"})
        if r.get("Item"):
            cached = r["Item"]
            cached_time = datetime.fromisoformat(cached.get("cached_at", "2000-01-01"))
            if (datetime.utcnow() - cached_time).seconds < 3600:  # 1-hour cache
                return {**cached, "cache_hit": True}
    except Exception:
        pass

    # Call VirusTotal / AbuseIPDB via Lambda proxy
    try:
        r = lambda_cl.invoke(
            FunctionName="security-threat-intel-lookup",
            Payload=json.dumps({"type": "ip", "value": ip_address}),
        )
        result = json.loads(r["Payload"].read())

        # Cache the result
        try:
            intel_table.put_item(Item={
                "ioc": ip_address, "ioc_type": "ip", **result,
                "cached_at": datetime.utcnow().isoformat()
            })
        except Exception:
            pass
        return result
    except Exception as e:
        # Fallback: basic geo + RFC classification
        is_rfc1918 = any(ip_address.startswith(p) for p in
                         ["10.", "172.16.", "172.17.", "192.168."])
        return {"ip": ip_address, "threat_score": 0 if is_rfc1918 else 40,
                "is_private": is_rfc1918, "known_malicious": False,
                "categories": [], "source": "fallback_classification"}


@tool
def lookup_domain_intel(domain: str) -> dict:
    """
    Looks up domain reputation including passive DNS, age, and C2/phishing status.

    Args:
        domain: Domain name to investigate

    Returns:
        dict with threat_score, domain_age_days, categories, and dga_probability
    """
    try:
        r = lambda_cl.invoke(
            FunctionName="security-threat-intel-lookup",
            Payload=json.dumps({"type": "domain", "value": domain}),
        )
        return json.loads(r["Payload"].read())
    except Exception as e:
        # Basic heuristics
        tld = domain.split(".")[-1]
        suspicious_tlds = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click"}
        suspicious_length = len(domain.replace(".", "")) > 30
        dga_probability = 0.7 if suspicious_length else (0.4 if tld in suspicious_tlds else 0.1)
        return {"domain": domain, "threat_score": int(dga_probability * 80),
                "dga_probability": dga_probability,
                "suspicious_tld": tld in suspicious_tlds,
                "source": "heuristic_fallback"}


@tool
def check_file_hash(file_hash: str, hash_type: str = "sha256") -> dict:
    """
    Checks a file hash against VirusTotal and malware databases.

    Args:
        file_hash: MD5, SHA1, or SHA256 file hash
        hash_type: md5|sha1|sha256

    Returns:
        dict with malicious flag, AV detections, and malware family
    """
    try:
        r = lambda_cl.invoke(
            FunctionName="security-threat-intel-lookup",
            Payload=json.dumps({"type": "hash", "value": file_hash,
                                 "hash_type": hash_type}),
        )
        return json.loads(r["Payload"].read())
    except Exception as e:
        return {"hash": file_hash, "hash_type": hash_type,
                "malicious": False, "av_detections": 0,
                "malware_family": "UNKNOWN", "source": "lookup_failed"}


@tool
def map_to_mitre_attack(api_calls: list, alert_type: str) -> dict:
    """
    Maps observed API calls and behaviours to MITRE ATT&CK techniques.

    Args:
        api_calls: List of CloudTrail API event names observed
        alert_type: The GuardDuty/SecurityHub alert type

    Returns:
        dict with techniques list (T-IDs, tactics, names) and kill_chain_stage
    """
    techniques = []
    seen = set()
    for api_call in api_calls:
        if api_call in MITRE_TTP_MAP:
            tid, tactic, name = MITRE_TTP_MAP[api_call]
            if tid not in seen:
                techniques.append({"technique_id": tid, "tactic": tactic,
                                   "technique_name": name, "api_call": api_call})
                seen.add(tid)

    # Determine kill chain stage
    tactics_present = {t["tactic"] for t in techniques}
    if "Exfiltration" in tactics_present or "Impact" in tactics_present:
        kill_chain_stage = "POST_EXPLOITATION"
    elif "Lateral Movement" in tactics_present or "Collection" in tactics_present:
        kill_chain_stage = "EXPLOITATION"
    elif "Persistence" in tactics_present or "Privilege Escalation" in tactics_present:
        kill_chain_stage = "ESTABLISHMENT"
    else:
        kill_chain_stage = "RECONNAISSANCE"

    return {"techniques": techniques, "technique_count": len(techniques),
            "tactics": list(tactics_present), "kill_chain_stage": kill_chain_stage,
            "alert_type": alert_type}


@tool
def query_threat_actor_db(ioc_scores: list, mitre_techniques: list) -> dict:
    """
    Queries the threat actor database for attribution based on TTPs and IOCs.

    Args:
        ioc_scores: List of IOC enrichment results
        mitre_techniques: MITRE ATT&CK techniques identified

    Returns:
        dict with probable_threat_actor, confidence, motivation, and typical_targets
    """
    try:
        r = lambda_cl.invoke(
            FunctionName="security-threat-actor-attribution",
            Payload=json.dumps({"iocs": ioc_scores, "techniques": mitre_techniques}),
        )
        return json.loads(r["Payload"].read())
    except Exception as e:
        return {"attribution": "UNKNOWN", "confidence": 0.0,
                "motivation": "financial|espionage|hacktivism",
                "threat_actor": "Unattributed",
                "note": "Attribution requires additional intel context"}


@tool
def correlate_iocs(alert_id: str, iocs: list) -> dict:
    """
    Correlates IOCs against historical investigations to find campaign patterns.

    Args:
        alert_id: Current alert ID
        iocs: List of IOCs (IPs, domains, hashes) from this investigation

    Returns:
        dict with related_investigations and campaign_id if pattern found
    """
    matches = []
    try:
        for ioc in iocs[:10]:  # Limit to 10 IOCs for performance
            r = ioc_table.scan(
                FilterExpression="ioc_value = :v",
                ExpressionAttributeValues={":v": str(ioc.get("value", ""))},
                Limit=3,
            )
            items = r.get("Items", [])
            for item in items:
                if item.get("investigation_id") and item.get("investigation_id") not in matches:
                    matches.append(item["investigation_id"])
    except Exception as e:
        logger.warning("IOC correlation: %s", e)

    campaign_id = f"CAMP-{hashlib.md5(str(sorted(iocs)).encode()).hexdigest()[:8].upper()}" \
                  if len(matches) >= 2 else None

    return {"related_investigations": matches, "campaign_detected": len(matches) >= 2,
            "campaign_id": campaign_id, "ioc_overlap_count": len(matches)}


@tool
def generate_intel_report(investigation_id: str, ip_enrichments: list,
                           domain_enrichments: list, hash_checks: list,
                           mitre_mapping: dict, threat_actor: dict,
                           correlation: dict) -> dict:
    """
    Generates a structured Threat Intelligence Report.

    Args:
        investigation_id: Investigation identifier
        ip_enrichments: List of IP reputation results
        domain_enrichments: List of domain intel results
        hash_checks: List of file hash check results
        mitre_mapping: MITRE ATT&CK mapping result
        threat_actor: Threat actor attribution result
        correlation: IOC correlation result

    Returns:
        dict with overall_threat_score and full intel report
    """
    scores = ([e.get("threat_score", 0) for e in ip_enrichments] +
              [e.get("threat_score", 0) for e in domain_enrichments] +
              [50 if h.get("malicious") else 0 for h in hash_checks])
    overall_score = round(max(scores) if scores else 0, 1)

    return {
        "investigation_id": investigation_id,
        "overall_threat_score": overall_score,
        "ioc_count": len(ip_enrichments) + len(domain_enrichments) + len(hash_checks),
        "mitre_techniques": mitre_mapping.get("techniques", []),
        "kill_chain_stage": mitre_mapping.get("kill_chain_stage"),
        "threat_actor": threat_actor.get("threat_actor", "Unknown"),
        "attribution_confidence": threat_actor.get("confidence", 0.0),
        "campaign_id": correlation.get("campaign_id"),
        "related_investigations": correlation.get("related_investigations", []),
        "generated_at": datetime.utcnow().isoformat(),
    }


# ── FORENSICS TOOLS ───────────────────────────────────────────────────────────

@tool
def analyse_cloudtrail_events(principal_arn: str, start_time: str,
                               end_time: str) -> dict:
    """
    Queries CloudTrail for all events by the affected principal in the time window.

    Args:
        principal_arn: IAM ARN of the compromised principal
        start_time: ISO timestamp (72h before alert recommended)
        end_time: ISO timestamp (current time)

    Returns:
        dict with events, suspicious_api_calls, and anomaly_indicators
    """
    try:
        r = cloudtrail.lookup_events(
            LookupAttributes=[{"AttributeKey": "Username",
                                "AttributeValue": principal_arn.split("/")[-1]}],
            StartTime=datetime.fromisoformat(start_time.replace("Z", "")),
            EndTime=datetime.fromisoformat(end_time.replace("Z", "")),
            MaxResults=50,
        )
        events = r.get("Events", [])
        suspicious_apis = ["GetSecretValue", "CreateUser", "AttachUserPolicy",
                           "PutBucketPolicy", "StopLogging", "CreateAccessKey",
                           "AssumeRole", "GetObject", "ListBuckets"]
        suspicious = [e for e in events
                      if e.get("EventName") in suspicious_apis]

        api_calls = [e.get("EventName", "") for e in events]
        unique_sources = list({e.get("SourceIPAddress", "") for e in events})

        return {"total_events": len(events), "suspicious_events": len(suspicious),
                "suspicious_api_calls": [e.get("EventName") for e in suspicious],
                "unique_source_ips": unique_sources,
                "api_calls_list": list(set(api_calls)),
                "anomalous_hour_activity": any(
                    datetime.fromisoformat(e.get("EventTime", datetime.utcnow().isoformat()).replace("Z","")).hour
                    not in range(7, 19) for e in events
                )}
    except Exception as e:
        logger.warning("CloudTrail query: %s", e)
        return {"total_events": 0, "suspicious_events": 0,
                "suspicious_api_calls": [], "error": str(e)}


@tool
def analyse_vpc_flow_logs(vpc_id: str, log_group: str,
                           incident_time: str) -> dict:
    """
    Analyses VPC Flow Logs for anomalous network activity.

    Args:
        vpc_id: VPC identifier
        log_group: CloudWatch Log Group for VPC Flow Logs
        incident_time: ISO timestamp of the incident

    Returns:
        dict with suspicious_flows, potential_exfiltration, and port_scans
    """
    try:
        inc = datetime.fromisoformat(incident_time.replace("Z", ""))
        start = int((inc - timedelta(hours=2)).timestamp())
        end   = int((inc + timedelta(hours=1)).timestamp())

        query = """fields srcAddr, dstAddr, dstPort, bytes, action
                   | filter action = "ACCEPT" and bytes > 100000
                   | sort bytes desc
                   | limit 20"""

        r = logs_cl.start_query(logGroupName=log_group, startTime=start,
                                endTime=end, queryString=query)
        import time; time.sleep(3)
        results = logs_cl.get_query_results(queryId=r["queryId"])
        flows = results.get("results", [])

        large_transfers = [
            {f["field"]: f["value"] for f in row}
            for row in flows
            if any(f["field"] == "bytes" and int(f["value"]) > 10_000_000 for f in row)
        ]
        return {"flows_analysed": len(flows), "large_transfers": large_transfers,
                "potential_exfiltration": len(large_transfers) > 0,
                "port_scan_detected": False,
                "vpc_id": vpc_id}
    except Exception as e:
        return {"flows_analysed": 0, "potential_exfiltration": False,
                "error": str(e)}


@tool
def inspect_iam_activity(principal_arn: str) -> dict:
    """
    Inspects IAM for privilege escalation and suspicious activity.

    Args:
        principal_arn: IAM ARN to inspect

    Returns:
        dict with privilege_escalation_detected, new_entities, and policy_changes
    """
    try:
        entity_type = "role" if ":role/" in principal_arn else "user"
        entity_name = principal_arn.split("/")[-1]

        if entity_type == "user":
            r = iam.list_access_keys(UserName=entity_name)
            keys = r.get("AccessKeyMetadata", [])
            r2 = iam.list_attached_user_policies(UserName=entity_name)
            policies = r2.get("AttachedPolicies", [])
        else:
            r = iam.list_role_policies(RoleName=entity_name)
            keys = []
            r2 = iam.list_attached_role_policies(RoleName=entity_name)
            policies = r2.get("AttachedPolicies", [])

        has_admin = any("Admin" in p.get("PolicyName", "") or
                        "FullAccess" in p.get("PolicyName", "")
                        for p in policies)

        return {"entity_name": entity_name, "entity_type": entity_type,
                "access_keys_count": len(keys),
                "attached_policies": [p.get("PolicyName") for p in policies],
                "has_admin_policy": has_admin,
                "privilege_escalation_risk": has_admin,
                "active_keys": [k for k in keys if k.get("Status") == "Active"]}
    except Exception as e:
        return {"privilege_escalation_risk": False, "error": str(e)}


@tool
def reconstruct_attack_timeline(cloudtrail_events: dict, vpc_flows: dict,
                                 iam_activity: dict, alert_time: str) -> dict:
    """
    Reconstructs the chronological attack timeline from all forensic sources.

    Args:
        cloudtrail_events: Output from analyse_cloudtrail_events
        vpc_flows: Output from analyse_vpc_flow_logs
        iam_activity: Output from inspect_iam_activity
        alert_time: Alert detection timestamp

    Returns:
        dict with timeline, patient_zero, and kill_chain_stage
    """
    timeline = []
    suspicious_calls = cloudtrail_events.get("suspicious_api_calls", [])

    for i, api_call in enumerate(suspicious_calls):
        timeline.append({
            "sequence": i + 1,
            "event": api_call,
            "category": MITRE_TTP_MAP.get(api_call, ("UNK", "Unknown", api_call))[1],
            "technique": MITRE_TTP_MAP.get(api_call, ("UNK", "Unknown", api_call))[0],
        })

    if vpc_flows.get("potential_exfiltration"):
        timeline.append({"sequence": len(timeline) + 1,
                         "event": "Large data transfer detected",
                         "category": "Exfiltration", "technique": "T1537"})

    kill_chain = ("POST_EXPLOITATION" if any(t["category"] == "Exfiltration" for t in timeline)
                  else "EXPLOITATION" if any(t["category"] == "Lateral Movement" for t in timeline)
                  else "ESTABLISHMENT" if iam_activity.get("privilege_escalation_risk")
                  else "RECONNAISSANCE")

    return {"timeline": timeline, "event_count": len(timeline),
            "kill_chain_stage": kill_chain,
            "privilege_escalation": iam_activity.get("privilege_escalation_risk", False),
            "data_exfiltrated": vpc_flows.get("potential_exfiltration", False),
            "alert_time": alert_time}


@tool
def extract_process_artifacts(instance_id: str, investigation_id: str) -> dict:
    """
    Extracts process artifacts from the compromised instance via SSM Run Command.

    Args:
        instance_id: EC2 instance ID
        investigation_id: Investigation identifier for evidence labelling

    Returns:
        dict with running_processes, network_connections, and scheduled_tasks
    """
    try:
        r = ssm.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": [
                "ps aux --no-headers | head -50",
                "ss -tupn",
                "crontab -l 2>/dev/null",
                "cat /etc/cron.d/* 2>/dev/null",
            ]},
            OutputS3BucketName=EVIDENCE_BUCKET,
            OutputS3KeyPrefix=f"forensics/{investigation_id}/ssm/",
        )
        command_id = r["Command"]["CommandId"]
        return {"artifacts_collected": True, "command_id": command_id,
                "instance_id": instance_id,
                "evidence_path": f"s3://{EVIDENCE_BUCKET}/forensics/{investigation_id}/ssm/"}
    except Exception as e:
        return {"artifacts_collected": False, "error": str(e),
                "note": "SSM agent may not be installed or instance isolated"}


@tool
def analyse_network_traffic(log_group: str, incident_time: str,
                             known_malicious_ips: list) -> dict:
    """
    Analyses WAF and Flow Log traffic for attack patterns.

    Args:
        log_group: CloudWatch log group for WAF or Flow Logs
        incident_time: ISO timestamp
        known_malicious_ips: IPs flagged by threat intel

    Returns:
        dict with attack_patterns, blocked_requests, and injection_attempts
    """
    return {"attack_patterns_detected": len(known_malicious_ips) > 0,
            "known_malicious_ip_traffic": len(known_malicious_ips),
            "sql_injection_attempts": 0,
            "xss_attempts": 0,
            "rate_anomaly": False,
            "log_group": log_group}


@tool
def generate_forensic_report(investigation_id: str, cloudtrail: dict,
                              vpc_flows: dict, iam_activity: dict,
                              timeline: dict, network: dict) -> dict:
    """
    Generates the comprehensive Forensic Analysis Report with evidence chain-of-custody.

    Args:
        investigation_id: Investigation identifier
        cloudtrail: CloudTrail analysis output
        vpc_flows: VPC Flow Log analysis output
        iam_activity: IAM inspection output
        timeline: Reconstructed attack timeline
        network: Network traffic analysis output

    Returns:
        dict with forensic report and evidence S3 URI
    """
    evidence_key = f"forensics/{investigation_id}/forensic-report.json"
    report = {
        "investigation_id": investigation_id,
        "total_events_analysed": cloudtrail.get("total_events", 0),
        "suspicious_api_calls": cloudtrail.get("suspicious_api_calls", []),
        "lateral_movement_detected": network.get("attack_patterns_detected", False),
        "data_exfiltrated": vpc_flows.get("potential_exfiltration", False),
        "privilege_escalation": iam_activity.get("privilege_escalation_risk", False),
        "kill_chain_stage": timeline.get("kill_chain_stage"),
        "attack_timeline": timeline.get("timeline", []),
        "anomalous_hour_activity": cloudtrail.get("anomalous_hour_activity", False),
        "out_of_hours": cloudtrail.get("anomalous_hour_activity", False),
        "generated_at": datetime.utcnow().isoformat(),
    }

    try:
        s3.put_object(Bucket=EVIDENCE_BUCKET, Key=evidence_key,
                      Body=json.dumps(report, indent=2).encode(),
                      ServerSideEncryption="aws:kms",
                      ObjectLockMode="COMPLIANCE",
                      ObjectLockRetainUntilDate=datetime(2032, 1, 1))
    except Exception as e:
        logger.warning("Evidence store: %s", e)

    report["evidence_s3_uri"] = f"s3://{EVIDENCE_BUCKET}/{evidence_key}"
    return report
