# Stratus Red Team - KQL Threat Detection Rules

This repository contains KQL (Kusto Query Language) threat detection rules for detecting attack techniques emulated by Stratus Red Team.

## Structure

- **aws/** - AWS-specific detection rules
- **azure/** - Azure-specific detection rules
- **gcp/** - Google Cloud Platform detection rules
- **kubernetes/** - Kubernetes-specific detection rules

## Coverage

Each folder contains detection rules mapped to Stratus Red Team attack techniques, including:
- Credential Access
- Persistence
- Privilege Escalation
- Defense Evasion
- Lateral Movement
- Exfiltration
- Impact

## Usage

These rules are designed for use with:
- Vega.io
- Microsoft Sentinel (Azure Sentinel)
- Azure Monitor
- Any KQL-compatible SIEM platform

Each rule includes:
- Technique name and ID
- MITRE ATT&CK mapping
- Detection logic
- Recommended severity
- Query parameters
