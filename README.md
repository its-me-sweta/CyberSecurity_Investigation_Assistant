# Cybersecurity Investigation Agent

## Multi-Agent AI Security Pipeline | Strands Agents SDK + Amazon Bedrock Nova Pro

## Pipeline

```
Alert → Threat Intel → Forensics → Blast Radius →
Containment → Remediation → Reporting
```

## Alert Sources

GuardDuty · Security Hub · CloudTrail · VPC Flow Logs · WAF · Macie · Inspector

## NIST IR Severity

| Priority | Response SLA | Actions                             |
| -------- | ------------ | ----------------------------------- |
| CRITICAL | 15 min       | IR bridge + CISO + auto-containment |
| HIGH     | 1 hour       | IR team + auto-containment          |
| MEDIUM   | 4 hours      | Investigate + monitor               |
| LOW      | 8 hours      | Enrich + auto-close if FP           |

## Quick Start

```bash
pip install -r requirements.txt
uvicorn main:app --reload
```
