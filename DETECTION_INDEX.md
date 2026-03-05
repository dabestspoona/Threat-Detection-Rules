# Stratus Red Team Detection Rules - Complete Index

Comprehensive KQL threat detection rules for all Stratus Red Team attack techniques across cloud platforms.

## Overview

| Platform | Rules | Tactics Covered |
|----------|-------|-----------------|
| AWS | 23 | Credential Access, Persistence, Privilege Escalation, Defense Evasion, Exfiltration, Impact, Lateral Movement, Discovery, Execution |
| Azure | 17 | Credential Access, Persistence, Privilege Escalation, Defense Evasion, Exfiltration, Impact, Discovery, Execution |
| GCP | 16 | Credential Access, Persistence, Privilege Escalation, Defense Evasion, Exfiltration, Impact, Discovery, Execution |
| Kubernetes | 16 | Credential Access, Persistence, Privilege Escalation, Defense Evasion, Lateral Movement, Exfiltration, Impact, Discovery |
| **Total** | **72** | **All MITRE ATT&CK Cloud Tactics** |

## MITRE ATT&CK Coverage

### Initial Access
- Cloud service exploitation via stolen credentials
- Container registry access

### Credential Access (TA0006)
- T1552.005: Cloud Instance Metadata API
- T1552.007: Container API

**Detection Rules:**
- AWS: 2 rules
- Azure: 1 rule
- GCP: 1 rule
- Kubernetes: 2 rules

### Persistence (TA0003)
- T1136.003: Create Cloud Account
- T1098.001: Additional Cloud Credentials
- T1098: Account Manipulation
- T1053.007: Container Orchestration Job

**Detection Rules:**
- AWS: 3 rules
- Azure: 2 rules
- GCP: 2 rules
- Kubernetes: 2 rules

### Privilege Escalation (TA0004)
- T1098.003: Additional Cloud Roles
- T1550.001: Application Access Token
- T1611: Escape to Host

**Detection Rules:**
- AWS: 2 rules
- Azure: 2 rules
- GCP: 2 rules
- Kubernetes: 3 rules

### Defense Evasion (TA0005)
- T1562.008: Disable Cloud Logs
- T1070.002: Clear Cloud Logs
- T1562.007: Disable or Modify Cloud Firewall
- T1562.001: Disable or Modify Tools

**Detection Rules:**
- AWS: 4 rules
- Azure: 3 rules
- GCP: 2 rules
- Kubernetes: 3 rules

### Discovery (TA0007)
- T1619: Cloud Storage Object Discovery
- T1087.004: Cloud Account Discovery
- T1580: Cloud Infrastructure Discovery
- T1069.003: Cloud Groups Discovery

**Detection Rules:**
- AWS: 3 rules
- Azure: 2 rules
- GCP: 2 rules
- Kubernetes: 2 rules

### Lateral Movement (TA0008)
- T1550.001: Application Access Token
- T1609: Container Administration Command
- T1572: Protocol Tunneling

**Detection Rules:**
- AWS: 1 rule
- Azure: 0 rules
- GCP: 0 rules
- Kubernetes: 2 rules

### Exfiltration (TA0010)
- T1537: Transfer Data to Cloud Account
- T1530: Data from Cloud Storage
- T1048: Exfiltration Over Alternative Protocol

**Detection Rules:**
- AWS: 4 rules
- Azure: 3 rules
- GCP: 3 rules
- Kubernetes: 1 rule

### Impact (TA0040)
- T1485: Data Destruction
- T1489: Service Stop

**Detection Rules:**
- AWS: 3 rules
- Azure: 3 rules
- GCP: 3 rules
- Kubernetes: 2 rules

### Execution (TA0002)
- T1651: Cloud Administration Command
- T1609: Container Administration Command

**Detection Rules:**
- AWS: 2 rules
- Azure: 1 rule
- GCP: 1 rule
- Kubernetes: Covered in Lateral Movement

## Severity Distribution

| Severity | Count | Percentage |
|----------|-------|------------|
| Critical | 15 | 21% |
| High | 26 | 36% |
| Medium | 18 | 25% |
| Low | 13 | 18% |

## Detection Rule Categories

### 1. Credential Theft & Access
Monitor for unauthorized access to:
- Cloud metadata services
- Service account tokens
- Key material and secrets
- Password data

### 2. Persistence Mechanisms
Detect creation of:
- Backdoor accounts
- Additional credentials
- Privileged service principals
- Persistent container workloads

### 3. Privilege Escalation
Alert on:
- Assignment of admin roles
- Policy modifications
- Cross-account access
- Container privilege escalation

### 4. Defense Evasion
Track attempts to:
- Disable logging and monitoring
- Delete audit trails
- Modify firewall rules
- Remove security controls

### 5. Data Exfiltration
Identify:
- Snapshot sharing
- Public access changes
- External replication
- Unusual data transfers

### 6. Resource Destruction
Monitor for:
- Deletion of critical resources
- Service disruption
- Data destruction
- Namespace/project deletion

## Quick Start

### Prerequisites
- Azure Sentinel or KQL-compatible SIEM
- Cloud audit logs ingested:
  - AWS CloudTrail → AWSCloudTrail table
  - Azure Activity Logs → AzureActivity table
  - Azure AD Audit Logs → AuditLogs table
  - GCP Audit Logs → GCPAuditLogs table
  - Kubernetes Audit Logs → KubeAuditLogs table

### Deployment Steps

1. **Import Detection Rules**
   - Navigate to Azure Sentinel → Analytics → Import
   - Import .kql files from respective platform folders

2. **Configure Alert Actions**
   - Set up notification channels
   - Configure automated response playbooks
   - Define escalation procedures

3. **Tune Thresholds**
   - Adjust timeframes based on your environment
   - Modify count thresholds for enumeration rules
   - Whitelist known-good automation accounts

4. **Enable Continuous Monitoring**
   - Schedule queries to run at appropriate intervals
   - Set up dashboards for visibility
   - Configure log retention policies

## Customization Guide

### Common Adjustments

**Timeframe:**
```kql
let timeframe = 1h;  // Change to 15m, 6h, 24h as needed
```

**Thresholds:**
```kql
| where RequestCount >= 5  // Adjust based on baseline activity
```

**Exclusions:**
```kql
| where UserName !in ("automation@company.com", "service-account@company.com")
```

**Additional Context:**
```kql
| join kind=inner (
    IdentityInfo
) on $left.UserName == $right.AccountUPN
```

## Testing with Stratus Red Team

### Installation
```bash
# Download Stratus Red Team
curl -sLO https://github.com/DataDog/stratus-red-team/releases/latest/download/stratus-red-team_linux_amd64
chmod +x stratus-red-team_linux_amd64

# Or use Homebrew
brew install datadog/stratus-red-team/stratus-red-team
```

### Test Detection Rules

```bash
# List all available techniques
stratus list

# AWS - Test credential access
stratus detonate aws.credential-access.ec2-get-password-data

# Azure - Test persistence
stratus detonate azure.persistence.service-principal-credentials

# GCP - Test privilege escalation
stratus detonate gcp.privilege-escalation.impersonate-service-account

# Kubernetes - Test container escape
stratus detonate k8s.privilege-escalation.privileged-pod

# Clean up after testing
stratus cleanup --all
```

### Validation Process

1. **Deploy Detection Rule** - Import KQL rule to SIEM
2. **Execute Stratus Technique** - Run corresponding attack simulation
3. **Verify Alert** - Confirm alert fires within expected timeframe
4. **Review False Positives** - Tune rule if necessary
5. **Document Baseline** - Record normal vs. anomalous behavior

## False Positive Management

### Common Sources

1. **Automation Tools**
   - CI/CD pipelines
   - Infrastructure-as-Code deployments
   - Backup services

   **Mitigation:** Whitelist known service accounts

2. **Administrative Activity**
   - Legitimate role assignments
   - Security team reconnaissance
   - Incident response activities

   **Mitigation:** Require ticketing reference in audit logs

3. **Cloud Provider Operations**
   - Managed service actions
   - Auto-scaling events
   - Health checks

   **Mitigation:** Filter by user agent or service account patterns

## Integration Patterns

### SOAR Integration
```kql
// Add enrichment for automated response
| extend
    AlertSeverity = Severity,
    AssignToTeam = case(
        Severity == "Critical", "SecOps-Tier1",
        Severity == "High", "SecOps-Tier2",
        "SecOps-Tier3"
    ),
    AutoResponseEnabled = case(
        ThreatType in ("DefenseEvasion", "Impact"), false,
        true
    )
```

### Threat Intelligence Correlation
```kql
// Correlate with known bad IPs
| join kind=inner (
    ThreatIntelligenceIndicator
    | where TimeGenerated >= ago(14d)
    | where Active == true
) on $left.SourceIP == $right.NetworkIP
```

### User and Entity Behavior Analytics (UEBA)
```kql
// Compare against baseline behavior
| join kind=leftouter (
    BehaviorAnalytics
    | where ActivityType == "CloudResourceAccess"
) on $left.UserName == $right.UserName
| where UsersInsights has "FirstTimeUserPerformedAction"
```

## Maintenance

### Weekly Tasks
- Review triggered alerts
- Update whitelists
- Check for new Stratus techniques

### Monthly Tasks
- Tune thresholds based on FP rate
- Review detection coverage gaps
- Update MITRE ATT&CK mappings

### Quarterly Tasks
- Test all detection rules with Stratus
- Update rules for new cloud services
- Review and update documentation

## Support and Contribution

### Reporting Issues
- File issues for false negatives
- Document cloud service changes that break detections
- Share tuning recommendations

### Contributing
- Submit new detection rules
- Improve existing queries
- Add support for additional Stratus techniques

## References

- [Stratus Red Team GitHub](https://github.com/DataDog/stratus-red-team)
- [MITRE ATT&CK Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/)
- [Azure Sentinel Documentation](https://docs.microsoft.com/azure/sentinel/)
- [KQL Language Reference](https://docs.microsoft.com/azure/data-explorer/kusto/query/)

## License

These detection rules are provided for defensive security purposes. Use responsibly and only in authorized environments.
