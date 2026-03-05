# GCP Threat Detection Rules

KQL detection rules for Stratus Red Team GCP attack techniques.

## Detection Coverage

### Credential Access (T1552.005)
- `credential-access-retrieve-compute-instance-metadata.kql` - Detects access to instance metadata service

### Persistence (T1136, T1098)
- `persistence-create-service-account.kql` - Detects creation of service accounts
- `persistence-create-service-account-key.kql` - Detects creation of service account keys

### Privilege Escalation (T1098.003, T1550.001)
- `privilege-escalation-grant-iam-roles.kql` - Detects granting of privileged IAM roles
- `privilege-escalation-impersonate-service-account.kql` - Detects service account impersonation

### Defense Evasion (T1562, T1070)
- `defense-evasion-disable-logging.kql` - Detects disabling of logging sinks
- `defense-evasion-modify-firewall-rules.kql` - Detects modification of VPC firewall rules

### Exfiltration (T1530, T1537)
- `exfiltration-storage-bucket-public-access.kql` - Detects making storage buckets public
- `exfiltration-share-compute-disk.kql` - Detects sharing of compute disks
- `exfiltration-share-compute-image.kql` - Detects sharing of compute images

### Impact (T1485, T1489)
- `impact-delete-storage-bucket.kql` - Detects deletion of storage buckets
- `impact-delete-compute-instance.kql` - Detects deletion of compute instances
- `impact-delete-sql-instance.kql` - Detects deletion of CloudSQL instances

### Discovery (T1580, T1087)
- `discovery-enumerate-projects.kql` - Detects enumeration of GCP projects
- `discovery-enumerate-service-accounts.kql` - Detects enumeration of service accounts

### Execution (T1651)
- `execution-run-command-compute-instance.kql` - Detects command execution on compute instances

## Data Sources

These rules require:
- GCP Audit Logs ingested into Azure Sentinel/Log Analytics

## Configuration

Ensure the following tables are available:
- `GCPAuditLogs`

## Note

GCP audit logs may need custom ingestion setup via:
- Google Cloud Pub/Sub connector
- Azure Logic Apps
- Custom log collection
