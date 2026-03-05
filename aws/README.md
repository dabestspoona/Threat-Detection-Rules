# AWS Threat Detection Rules

KQL detection rules for Stratus Red Team AWS attack techniques.

## Detection Coverage

### Credential Access (T1552)
- `credential-access-retrieve-ec2-password-data.kql` - Detects attempts to retrieve EC2 instance password data
- `credential-access-steal-ec2-instance-credentials.kql` - Detects SSRF attacks against EC2 metadata service

### Persistence (T1136, T1098)
- `persistence-create-iam-user-backdoor.kql` - Detects creation of new IAM users
- `persistence-create-access-key.kql` - Detects creation of IAM access keys
- `persistence-create-admin-login-profile.kql` - Detects creation of console login profiles

### Privilege Escalation (T1098.003)
- `privilege-escalation-attach-admin-policy.kql` - Detects attachment of administrator policies
- `privilege-escalation-create-privileged-role.kql` - Detects creation of privileged IAM roles

### Defense Evasion (T1562, T1070)
- `defense-evasion-cloudtrail-stop.kql` - Detects stopping of CloudTrail logging
- `defense-evasion-delete-cloudtrail-logs.kql` - Detects deletion of CloudTrail logs
- `defense-evasion-disable-vpc-flow-logs.kql` - Detects disabling of VPC Flow Logs
- `defense-evasion-remove-security-group-ingress.kql` - Detects removal of security group rules

### Exfiltration (T1537, T1530)
- `exfiltration-s3-bucket-replication.kql` - Detects S3 bucket replication configuration
- `exfiltration-share-ebs-snapshot.kql` - Detects sharing of EBS snapshots
- `exfiltration-share-rds-snapshot.kql` - Detects sharing of RDS snapshots
- `exfiltration-s3-public-access.kql` - Detects making S3 buckets publicly accessible

### Impact (T1485, T1489)
- `impact-delete-s3-bucket.kql` - Detects deletion of S3 buckets
- `impact-terminate-ec2-instances.kql` - Detects termination of EC2 instances
- `impact-delete-rds-database.kql` - Detects deletion of RDS databases

### Lateral Movement (T1550.001)
- `lateral-movement-assume-role-cross-account.kql` - Detects cross-account role assumption

### Discovery (T1619, T1087, T1580)
- `discovery-enumerate-s3-buckets.kql` - Detects S3 bucket enumeration
- `discovery-enumerate-iam-principals.kql` - Detects IAM principal enumeration
- `discovery-enumerate-lambda-functions.kql` - Detects Lambda function enumeration

### Execution (T1651)
- `execution-execute-commands-via-ssm.kql` - Detects command execution via Systems Manager
- `execution-invoke-lambda-function.kql` - Detects Lambda function invocations

## Data Sources

These rules require:
- AWS CloudTrail logs ingested into Azure Sentinel/Log Analytics
- VPC Flow Logs (for metadata service detection)

## Configuration

Ensure the following tables are available:
- `AWSCloudTrail`
- `AWSVPCFlow`
