# Azure Threat Detection Rules

KQL detection rules for Stratus Red Team Azure attack techniques.

## Detection Coverage

### Credential Access (T1552.005)
- `credential-access-vm-user-data.kql` - Detects access to VM custom data/user data

### Persistence (T1136, T1098)
- `persistence-create-service-principal.kql` - Detects creation of service principals
- `persistence-create-service-principal-credentials.kql` - Detects addition of credentials to service principals

### Privilege Escalation (T1098.003)
- `privilege-escalation-assign-privileged-role.kql` - Detects assignment of privileged Azure AD roles
- `privilege-escalation-assign-owner-role.kql` - Detects assignment of Owner role

### Defense Evasion (T1562, T1070)
- `defense-evasion-disable-diagnostic-settings.kql` - Detects disabling of diagnostic settings
- `defense-evasion-delete-activity-logs.kql` - Detects deletion of activity logs
- `defense-evasion-modify-nsg-rules.kql` - Detects modification of NSG rules

### Exfiltration (T1530, T1537)
- `exfiltration-storage-account-public-access.kql` - Detects enabling public access on storage accounts
- `exfiltration-share-vm-snapshot.kql` - Detects sharing of VM disk snapshots
- `exfiltration-export-disk-through-sas.kql` - Detects generation of SAS tokens for disk export

### Impact (T1485, T1489)
- `impact-delete-storage-account.kql` - Detects deletion of storage accounts
- `impact-delete-vm.kql` - Detects deletion of virtual machines
- `impact-delete-sql-database.kql` - Detects deletion of Azure SQL databases

### Discovery (T1580)
- `discovery-enumerate-subscriptions.kql` - Detects enumeration of Azure subscriptions
- `discovery-enumerate-resources.kql` - Detects enumeration of Azure resources

### Execution (T1651)
- `execution-run-command-vm.kql` - Detects command execution via Run Command

## Data Sources

These rules require:
- Azure Activity logs
- Azure AD Audit logs

## Configuration

Ensure the following tables are available:
- `AzureActivity`
- `AuditLogs`
