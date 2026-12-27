# AI Threat Detection System on AWS

![AWS](https://img.shields.io/badge/AWS-Cloud%20Security-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)
![GuardDuty](https://img.shields.io/badge/Amazon-GuardDuty-DD344C?style=for-the-badge)
![EventBridge](https://img.shields.io/badge/Amazon-EventBridge-FF4F8B?style=for-the-badge)
![Lambda](https://img.shields.io/badge/AWS-Lambda%20(Python%203.14)-FF9900?style=for-the-badge&logo=awslambda&logoColor=white)
![SNS](https://img.shields.io/badge/Amazon-SNS-D93F87?style=for-the-badge)
![Architecture](https://img.shields.io/badge/Architecture-Event--Driven%20Serverless-blue?style=for-the-badge)

An **event-driven, serverless cloud security pipeline** built on AWS that continuously monitors account activity, detects threats in real time, enriches findings with severity classification and category-specific remediation guidance, and dispatches instant multi-channel alerts via Email and SMS.

> **Full Step-by-Step Setup Guide:** See [DOCUMENTATION.md](./DOCUMENTATION.md) for the complete AWS Management Console walkthrough, IAM policy JSON, Lambda source code, and testing instructions.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [AWS Services & Responsibilities](#aws-services--responsibilities)
- [End-to-End Workflow](#end-to-end-workflow)
- [Lambda Enrichment & Remediation Engine](#lambda-enrichment--remediation-engine)
- [Proof of Work](#proof-of-work)
- [Testing & Validation](#testing--validation)
- [Repository Structure](#repository-structure)
- [Roadmap: Extending to LLMOps + Cybersecurity](#roadmap-extending-to-llmops--cybersecurity)

---

## Overview

Modern cloud environments generate continuous control-plane and network telemetry. Manually polling consoles for security incidents introduces response latency and operational overhead. This project solves that by implementing an **automated, zero-server-management threat detection and alerting pipeline**:

- **Continuous Auditing:** AWS CloudTrail records management events across the AWS account.
- **Intelligent Threat Detection:** Amazon GuardDuty analyzes CloudTrail, VPC Flow Logs, and DNS logs to surface security findings.
- **Real-Time Event Routing:** Amazon EventBridge captures GuardDuty findings the moment they are generated and routes them to compute.
- **Serverless Enrichment:** AWS Lambda parses raw JSON findings, extracts affected EC2/network/IAM context, maps severity scores (`LOW`, `MEDIUM`, `HIGH`), and attaches actionable remediation steps.
- **Multi-Channel Alerting:** Amazon SNS delivers formatted security alerts to subscribers via **Email** and **SMS**.

---

## Architecture

```mermaid
flowchart LR
    A["AWS Account Activity<br/>(CloudTrail, VPC Flow, DNS)"] --> B["Amazon GuardDuty<br/>(Threat Detection)"]
    B -->|"GuardDuty Finding<br/>(JSON Event)"| C["Amazon EventBridge<br/>(Custom Event Rule)"]
    C -->|"Triggers"| D["AWS Lambda<br/>(Python 3.14 Processor)"]
    D -->|"Logs Execution"| E["Amazon CloudWatch<br/>(Logs & Monitoring)"]
    D -->|"Publishes Alert<br/>(IAM sns:Publish)"| F["Amazon SNS<br/>(Standard Topic)"]
    F --> G["Email Alert"]
    F --> H["SMS Alert"]
```

---

## AWS Services & Responsibilities

| Service | Role in Pipeline | Configuration Highlights |
| :--- | :--- | :--- |
| **AWS CloudTrail** | Activity Monitoring | Configured with a management-events trail (`management-events`) to record API calls and account activity. |
| **Amazon GuardDuty** | Threat Detection | Enabled with all GuardDuty features to continuously analyze CloudTrail, VPC Flow Logs, and DNS query logs for malicious or unauthorized behavior. |
| **Amazon EventBridge** | Event-Driven Routing | Custom rule matching `"source": ["aws.guardduty"]` and `"detail-type": ["GuardDuty Finding"]`, targeting the Lambda function. |
| **AWS Lambda** | Serverless Response Processing | **Python 3.14** (`x86_64`) function that parses findings, classifies severity, maps remediation advice, and publishes to SNS using `SNS_TOPIC_ARN`. |
| **AWS IAM** | Least-Privilege Access | Execution role with `AWSLambdaBasicExecutionRole` (CloudWatch logging) plus a scoped inline policy allowing `sns:Publish` only on the target SNS topic ARN. |
| **Amazon SNS** | Automated Notifications | Standard SNS topic (`Project-Topic`) with confirmed **Email** and **Phone SMS** subscriptions for real-time incident notification. |

---

## End-to-End Workflow

1. **Telemetry Collection:** AWS CloudTrail captures management events across the account while GuardDuty monitors underlying network and API signals.
2. **Finding Generation:** When suspicious activity occurs (e.g., an EC2 instance communicating with a blackholed IP, port scanning, or root credential usage), GuardDuty generates a structured finding with a numeric severity score and resource metadata.
3. **Event Matching:** EventBridge evaluates incoming events against the custom pattern:
   ```json
   {
     "source": ["aws.guardduty"],
     "detail-type": ["GuardDuty Finding"]
   }
   ```
4. **Serverless Processing:** EventBridge invokes the Python 3.14 Lambda function with the finding payload. The function extracts:
   - Finding type, description, region, and `eventFirstSeen` timestamp (formatted to UTC)
   - Numeric severity score and mapped severity label
   - EC2 `instanceId`, `publicIp`, and `iamInstanceProfile` ARN
   - Remote IPv4 address and port from `networkConnectionAction`
5. **Remediation Mapping & Dispatch:** The Lambda function selects category-specific remediation guidance and calls `sns.publish()` to send a human-readable alert to all confirmed Email and SMS subscribers.

---

## Lambda Enrichment & Remediation Engine

The Lambda processor transforms raw GuardDuty JSON into structured, actionable alerts:

### Severity Classification
| Numeric Score | Severity Label |
| :--- | :--- |
| `>= 7` | `HIGH` |
| `4` to `6.9` | `MEDIUM` |
| `< 4` | `LOW` |

### Category-Based Remediation Mapping
The `get_remediation(finding_type)` helper matches GuardDuty finding prefixes to tailored incident-response actions:

- **`Recon*`**: Review security groups, NACLs, and restrict unnecessary open ports.
- **`UnauthorizedAccess*`**: Audit IAM credentials and login activity; rotate keys or passwords if compromise is suspected.
- **`Trojan*` / `Backdoor*`**: Isolate the EC2 instance immediately; inspect running processes, network connections, and scan for malware.
- **`CryptoCurrency*`**: Investigate high CPU usage and running processes; stop the instance if unauthorized crypto mining is detected.
- **`Impact*`**: Investigate potential data impact or abuse; review logs and contain affected resources.
- **`Exfiltration*`**: Review outbound traffic and restrict suspicious external connections.
- **Default**: Directs responders to investigate IAM activity, network traffic, and resource behavior in the GuardDuty console.

---

## Proof of Work

### 1. Amazon GuardDuty Console Findings
The GuardDuty Summary dashboard displaying active findings by severity (`Medium` and `Low`), finding type distribution (`Trojan:EC2/BlackholeTraffic`, `Policy:IAMUser/RootCredentialUsage`), and affected resources:

![Amazon GuardDuty Console Summary](./guardduty_console_redacted.png)

### 2. Automated Amazon SNS Email Alert
Real-time formatted alert delivered by Amazon SNS (`Project-Topic`) for a `Trojan:EC2/BlackholeTraffic` finding (`MEDIUM`, Score: `5`), complete with instance context, UTC timestamp, recommended remediation steps, and a direct link to the AWS GuardDuty Findings Guide:

![Amazon SNS GuardDuty Email Alert](./guardduty_sns_email_redacted.png)

---

## Testing & Validation

The pipeline is validated using the AWS CLI `create-sample-findings` command to simulate real-world attack vectors without waiting for organic threats:

```bash
# Trojan / Malware Activity
aws guardduty create-sample-findings --detector-id <Your_Detector_ID> --finding-types "Trojan:EC2/BlackholeTraffic"

# Reconnaissance / Port Scan
aws guardduty create-sample-findings --detector-id <Your_Detector_ID> --finding-types "Recon:EC2/Portscan"

# Unauthorized Access (Tor Client)
aws guardduty create-sample-findings --detector-id <Your_Detector_ID> --finding-types "UnauthorizedAccess:EC2/TorClient"

# Cryptocurrency Mining
aws guardduty create-sample-findings --detector-id <Your_Detector_ID> --finding-types "CryptoCurrency:EC2/BitcoinTool.B"

# Backdoor / Command & Control
aws guardduty create-sample-findings --detector-id <Your_Detector_ID> --finding-types "Backdoor:EC2/C&CActivity.B"
```

Multiple threat types can also be triggered simultaneously:

```bash
aws guardduty create-sample-findings --detector-id <Your_Detector_ID> --finding-types "Recon:EC2/Portscan" "Trojan:EC2/BlackholeTraffic" "UnauthorizedAccess:EC2/TorClient"
```

---

## Repository Structure

```text
AI-Threat-Detection-System/
├── README.md                        # Project overview, architecture, workflow & proof of work
├── DOCUMENTATION.md                 # Complete AWS Console setup guide, IAM policy, Lambda code & CLI tests
├── guardduty_console_redacted.png   # Proof of work: GuardDuty Summary console screenshot
└── guardduty_sns_email_redacted.png # Proof of work: Automated SNS email alert screenshot
```

---

## Roadmap: Extending to LLMOps + Cybersecurity

While the current system demonstrates **Cloud Security** and **Event-Driven Serverless MLOps/Infrastructure** fundamentals (automated workflows, observability, and AWS service integration), it does not yet include an LLM inference layer. The next planned evolution introduces an **LLM Threat Analyst** and **Threat Dashboard** to bridge **Cybersecurity** and **LLMOps**:

```mermaid
flowchart LR
    A["Amazon GuardDuty<br/>(Security Findings)"] --> B["Amazon EventBridge<br/>(Event Routing)"]
    B --> C["AWS Lambda<br/>(Orchestration & Preprocessing)"]
    C --> D["LLM Threat Analyst<br/>(Explains Findings, Assesses Context,<br/>Recommends Remediation)"]
    D --> E["Amazon SNS<br/>(Enriched Security Alerts)"]
    D --> F["Threat Dashboard<br/>(Analysis & Monitoring)"]
```

Planned LLMOps capabilities for this next phase:
- **Contextual Threat Analysis:** Replace static prefix-based remediation with an LLM (e.g., via Amazon Bedrock) that correlates GuardDuty findings with CloudTrail context to explain *why* an event is risky.
- **Prompt Management & Evaluation:** Versioned system prompts and structured JSON output schemas for consistent triage summaries, false-positive scoring, and MITRE ATT&CK mapping.
- **Observability & Dashboarding:** Track LLM latency, token usage, cost, and alert triage metrics alongside live security findings in a dedicated Threat Dashboard.

