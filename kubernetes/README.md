# Kubernetes Threat Detection Rules

KQL detection rules for Stratus Red Team Kubernetes attack techniques.

## Detection Coverage

### Credential Access (T1552.007)
- `credential-access-steal-pod-serviceaccount-token.kql` - Detects access to service account tokens
- `discovery-enumerate-secrets.kql` - Detects enumeration of secrets across namespaces

### Persistence (T1053.007, T1136)
- `persistence-create-privileged-pod.kql` - Detects creation of privileged pods
- `persistence-create-service-account.kql` - Detects creation of service accounts

### Privilege Escalation (T1098.003, T1611)
- `privilege-escalation-create-cluster-admin-binding.kql` - Detects creation of cluster-admin bindings
- `privilege-escalation-create-privileged-role.kql` - Detects creation of privileged ClusterRoles
- `container-escape-mount-host-path.kql` - Detects pods with host path mounts for container escape

### Defense Evasion (T1070, T1562)
- `defense-evasion-delete-audit-logs.kql` - Detects deletion of audit log configurations
- `defense-evasion-disable-admission-controller.kql` - Detects modification of admission controllers
- `defense-evasion-modify-network-policy.kql` - Detects modification of network policies

### Lateral Movement (T1609, T1572)
- `lateral-movement-exec-into-pod.kql` - Detects command execution in pods
- `lateral-movement-port-forward.kql` - Detects port forwarding to pods

### Exfiltration (T1048)
- `exfiltration-create-external-service.kql` - Detects creation of LoadBalancer services

### Impact (T1489, T1485)
- `impact-delete-pods.kql` - Detects deletion of pods
- `impact-delete-namespace.kql` - Detects deletion of namespaces

### Discovery (T1552.007, T1069.003)
- `discovery-enumerate-secrets.kql` - Detects enumeration of secrets
- `discovery-enumerate-rbac.kql` - Detects enumeration of RBAC permissions

## Data Sources

These rules require:
- Kubernetes Audit Logs ingested into Azure Sentinel/Log Analytics

## Configuration

Ensure the following tables are available:
- `KubeAuditLogs`

Enable Kubernetes audit logging in your cluster:
- AKS: Enable diagnostic settings with `kube-audit` and `kube-audit-admin` logs
- EKS: Configure CloudWatch logging for audit logs
- GKE: Enable Cloud Audit Logs for Kubernetes
- Self-managed: Configure audit policy and webhook backend

## Audit Policy

Ensure your Kubernetes audit policy captures:
- Metadata level for read operations
- Request and Response level for write operations
- All access to secrets, configmaps, and RBAC resources
