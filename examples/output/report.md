# Security Incident Summary

- **Generated:** 2026-12-20T09:00:00Z
- **Tool:** cybersec-automation 1.0.0rc1 (offline-defensive)
- **Input:** `examples/events/mixed.jsonl`
- **Dataset:** synthetic
- **Time range:** 2026-12-20T09:00:00Z to 2026-12-20T09:46:45Z

> This report was generated offline from synthetic security events. No external systems were contacted.

## Executive summary

| Metric | Value |
|---|---|
| Events ingested | 76 |
| Unique events analysed | 66 |
| Duplicates suppressed | 10 |
| Findings | 14 |
| Incidents | 5 |
| Redactions applied | 29 |

### Findings by severity

| Severity | Findings |
|---|---|
| Critical | 4 |
| High | 7 |
| Medium | 3 |
| Low | 0 |
| Info | 0 |

### Top detection rules

| Rule | Name | Findings |
|---|---|---|
| `CLOUD-002` | Cloud audit logging tampering | 2 |
| `AUTH-003` | Failed logins followed by a successful login | 1 |
| `EDR-001` | Credential dumping tool observed | 1 |
| `AUTH-001` | Repeated failed logins for one account and source | 1 |
| `AUTH-002` | Privileged login from an external address | 1 |

### Top entities and techniques

| Account | Events |
|---|---|
| `alice` | 11 |
| `dave` | 7 |
| `svc_backup` | 6 |
| `bob` | 6 |
| `carol` | 5 |

| Source address | Events |
|---|---|
| `198.51.100.23` | 23 |
| `10.10.5.31` | 8 |
| `203.0.113.44` | 7 |
| `10.10.0.20` | 7 |
| `10.10.9.12` | 5 |

| MITRE ATT&CK technique | Findings |
|---|---|
| `T1110` | 2 |
| `T1078` | 2 |
| `T1562.008` | 2 |
| `T1003` | 1 |
| `T1021` | 1 |

## Incidents

### INC-0001 - Repeated failed logins for one account and source - user=alice (CRITICAL)

- **Window:** 2026-12-20T09:00:00Z to 2026-12-20T09:06:40Z
- **Events:** 13
- **Entities:** `user`=`alice`, `src_ip`=`203.0.113.44`, `host`=`srv-dc01.example.com`, `dst_host`=`srv-dc01.example.com`
- **MITRE ATT&CK:** T1110, T1078, T1621

| Time | Rule | Severity | Events | Summary |
|---|---|---|---|---|
| 2026-12-20T09:00:00Z | `AUTH-001` | high | 6 | Five or more failed authentications for the same account from the same source address within five minutes. |
| 2026-12-20T09:00:00Z | `AUTH-003` | critical | 5 | Three failed authentications for an account followed by a success within ten minutes, consistent with password guessing that succeeded. |
| 2026-12-20T09:06:00Z | `AUTH-004` | medium | 1 | A privileged account failed multi-factor authentication from an external address. |
| 2026-12-20T09:06:40Z | `AUTH-002` | high | 1 | A privileged account authenticated successfully from an address outside the internal network. |

**Recommended defensive actions**

- Rate-limit or block the source address and verify the account lockout policy.
- Confirm the account owner initiated the session; reset credentials and enforce MFA if not.
- Review authentication telemetry and confirm the account owner initiated the activity.
- Open an incident record and notify the on-call security analyst.
- Validate the correlated finding against the original telemetry before closing.

### INC-0002 - Sustained inbound denies from one source - src_ip=198.51.100.23 (CRITICAL)

- **Window:** 2026-12-20T09:10:00Z to 2026-12-20T09:30:40Z
- **Events:** 26
- **Entities:** `src_ip`=`198.51.100.23`, `host`=`fw-edge-01.example.com`, `dst_ip`=`10.10.0.20`, `user`=`carol`
- **MITRE ATT&CK:** T1046, T1133, T1562.008

| Time | Rule | Severity | Events | Summary |
|---|---|---|---|---|
| 2026-12-20T09:10:00Z | `FW-002` | medium | 15 | Fifteen or more denied inbound connections from the same source within five minutes, consistent with scanning. |
| 2026-12-20T09:10:04Z | `FW-001` | medium | 9 | The edge firewall denied external traffic to remote-administration or database ports from one source. |
| 2026-12-20T09:30:00Z | `CLOUD-002` | critical | 1 | Audit logging was stopped or deleted in the cloud control plane. |
| 2026-12-20T09:30:40Z | `CLOUD-002` | critical | 1 | Audit logging was stopped or deleted in the cloud control plane. |

**Recommended defensive actions**

- Restore audit logging and review the logging gap for unrecorded activity.
- Review the cloud audit trail for adjacent API calls by the same principal.
- Review firewall and IDS logs for the same source over the last 24 hours.
- Open an incident record and notify the on-call security analyst.
- Validate the correlated finding against the original telemetry before closing.

### INC-0003 - Cloud IAM privilege escalation - user=bob (CRITICAL)

- **Window:** 2026-12-20T09:25:00Z to 2026-12-20T09:26:20Z
- **Events:** 2
- **Entities:** `user`=`bob`, `src_ip`=`192.0.2.77`, `host`=`ws-027.example.com`, `process_name`=`mimikatz_sim`
- **MITRE ATT&CK:** T1098, T1003

| Time | Rule | Severity | Events | Summary |
|---|---|---|---|---|
| 2026-12-20T09:25:00Z | `CLOUD-001` | high | 1 | An identity or role policy change granted elevated permissions in the cloud control plane. |
| 2026-12-20T09:26:20Z | `EDR-001` | critical | 1 | Endpoint telemetry shows a known credential-dumping utility or a credential-access event. |

**Recommended defensive actions**

- Isolate the endpoint, preserve volatile evidence and rotate credentials exposed on the host.
- Collect endpoint telemetry and check the process lineage for persistence.
- Validate the IAM change against an approved change record and revert if unapproved.
- Review the cloud audit trail for adjacent API calls by the same principal.
- Open an incident record and notify the on-call security analyst.
- Validate the correlated finding against the original telemetry before closing.

### INC-0004 - Remote service execution utility - user=svc_backup (HIGH)

- **Window:** 2026-12-20T09:16:20Z to 2026-12-20T09:16:20Z
- **Events:** 1
- **Entities:** `user`=`svc_backup`, `host`=`srv-dc01.example.com`, `process_name`=`psexec_sim`
- **MITRE ATT&CK:** T1021, T1543.002

| Time | Rule | Severity | Events | Summary |
|---|---|---|---|---|
| 2026-12-20T09:16:20Z | `EDR-003` | high | 1 | A remote service execution utility was started on an endpoint, consistent with lateral movement. |

**Recommended defensive actions**

- Review lateral authentication logs and confirm the remote session was authorized.
- Collect endpoint telemetry and check the process lineage for persistence.
- Open an incident record and notify the on-call security analyst.
- Validate the correlated finding against the original telemetry before closing.

### INC-0005 - Bulk transfer utility started - user=dave (HIGH)

- **Window:** 2026-12-20T09:20:00Z to 2026-12-20T09:21:40Z
- **Events:** 4
- **Entities:** `user`=`dave`, `host`=`ws-014.example.com`, `process_name`=`rclone_sim`, `src_ip`=`10.10.0.20`, `dst_ip`=`203.0.113.201`
- **MITRE ATT&CK:** T1567, T1041, T1552

| Time | Rule | Severity | Events | Summary |
|---|---|---|---|---|
| 2026-12-20T09:20:00Z | `EDR-002` | high | 2 | A bulk copy utility associated with data staging or exfiltration was started on an endpoint. |
| 2026-12-20T09:21:00Z | `DATA-001` | high | 1 | An internal host sent more than 50 MB to a destination in a single connection. |
| 2026-12-20T09:21:40Z | `CLOUD-003` | high | 1 | A cloud secret was read by a principal calling from outside the internal network. |

**Recommended defensive actions**

- Inspect outbound transfer logs, confirm the data classification and block the destination if unauthorized.
- Collect endpoint telemetry and check the process lineage for persistence.
- Confirm the data classification of the transfer and contact the data owner.
- Review firewall and IDS logs for the same source over the last 24 hours.
- Review the cloud audit trail for adjacent API calls by the same principal.
- Open an incident record and notify the on-call security analyst.

## Detection coverage

| Metric | Value |
|---|---|
| Rules loaded | 15 |
| Rules evaluated | 15 |
| Rules with findings | 13 |
| Events analysed | 66 |

| Rule | Findings |
|---|---|
| `AUTH-001` | 1 |
| `AUTH-002` | 1 |
| `AUTH-003` | 1 |
| `AUTH-004` | 1 |
| `CLOUD-001` | 1 |
| `CLOUD-002` | 2 |
| `CLOUD-003` | 1 |
| `DATA-001` | 1 |
| `EDR-001` | 1 |
| `EDR-002` | 1 |
| `EDR-003` | 1 |
| `FW-001` | 1 |
| `FW-002` | 1 |

## Activity timeline

| Hour (UTC) | Events | Critical | High | Medium | Low | Info |
|---|---|---|---|---|---|---|
| 2026-12-20T09:00:00Z | 66 | 5 | 4 | 34 | 23 | 0 |

## Duplicate suppression

| Metric | Value |
|---|---|
| Mode | window |
| Window (seconds) | 300 |
| Input events | 76 |
| Unique events | 66 |
| Duplicates | 10 |
| Duplicate ratio | 13.2% |

Largest duplicate clusters:

| Fingerprint | Events | First seen | Last seen | Key |
|---|---|---|---|---|
| `03fc96881ae021d91e1b` | 2 | 2026-12-20T09:10:36Z | 2026-12-20T09:14:23Z | `source_type`=`firewall`, `event_type`=`network_deny`, `action`=`deny`, `outcome`=`blocked`, `src_ip`=`198.51.100.23`, `dst_ip`=`10.10.0.20`, `dst_port`=`143`, `host`=`fw-edge-01.example.com` |
| `14731354aa323c708692` | 2 | 2026-12-20T09:20:00Z | 2026-12-20T09:22:21Z | `source_type`=`edr`, `event_type`=`process_start`, `action`=`start`, `outcome`=`success`, `user`=`dave`, `host`=`ws-014.example.com`, `process_name`=`rclone_sim` |
| `28c476895fcd9ec239a4` | 2 | 2026-12-20T09:01:20Z | 2026-12-20T09:02:00Z | `source_type`=`auth`, `event_type`=`login_failure`, `action`=`login`, `outcome`=`failure`, `user`=`alice`, `src_ip`=`203.0.113.44`, `host`=`ws-014.example.com` |
| `374495e772a258b4794f` | 2 | 2026-12-20T09:00:40Z | 2026-12-20T09:04:00Z | `source_type`=`auth`, `event_type`=`login_failure`, `action`=`login`, `outcome`=`failure`, `user`=`alice`, `src_ip`=`203.0.113.44`, `host`=`ws-027.example.com` |
| `38f2c9d43cca69702300` | 2 | 2026-12-20T09:00:00Z | 2026-12-20T09:04:40Z | `source_type`=`auth`, `event_type`=`login_failure`, `action`=`login`, `outcome`=`failure`, `user`=`alice`, `src_ip`=`203.0.113.44`, `host`=`srv-dc01.example.com` |

## Data handling

| Setting | Value |
|---|---|
| Redaction enabled | True |
| Redaction mode | mask |
| Redactions applied | 29 |
| Redacted types | aws_access_key (2), email (22), password_assignment (2), secret_field (3) |

Sensitive values are replaced before the report is written. Detection fields (timestamps, users, addresses, process names) are preserved so findings remain actionable.

## Findings detail

| ID | Severity | Rule | Kind | Events | First seen | Entities |
|---|---|---|---|---|---|---|
| `FND-0001` | critical | `AUTH-003` Failed logins followed by a successful login | sequence | 5 | 2026-12-20T09:00:00Z | `user`=`alice` |
| `FND-0002` | critical | `EDR-001` Credential dumping tool observed | match | 1 | 2026-12-20T09:26:20Z | - |
| `FND-0003` | critical | `CLOUD-002` Cloud audit logging tampering | match | 1 | 2026-12-20T09:30:00Z | - |
| `FND-0004` | critical | `CLOUD-002` Cloud audit logging tampering | match | 1 | 2026-12-20T09:30:40Z | - |
| `FND-0005` | high | `AUTH-001` Repeated failed logins for one account and source | threshold | 6 | 2026-12-20T09:00:00Z | `user`=`alice`, `src_ip`=`203.0.113.44` |
| `FND-0006` | high | `AUTH-002` Privileged login from an external address | match | 1 | 2026-12-20T09:06:40Z | - |
| `FND-0007` | high | `EDR-003` Remote service execution utility | match | 1 | 2026-12-20T09:16:20Z | - |
| `FND-0008` | high | `EDR-002` Bulk transfer utility started | match | 2 | 2026-12-20T09:20:00Z | - |
| `FND-0009` | high | `DATA-001` Large outbound transfer from an internal host | match | 1 | 2026-12-20T09:21:00Z | - |
| `FND-0010` | high | `CLOUD-003` Secret access from an external address | match | 1 | 2026-12-20T09:21:40Z | - |
| `FND-0011` | high | `CLOUD-001` Cloud IAM privilege escalation | match | 1 | 2026-12-20T09:25:00Z | - |
| `FND-0012` | medium | `AUTH-004` MFA failure for a privileged account | match | 1 | 2026-12-20T09:06:00Z | - |
| `FND-0013` | medium | `FW-002` Sustained inbound denies from one source | threshold | 15 | 2026-12-20T09:10:00Z | `src_ip`=`198.51.100.23` |
| `FND-0014` | medium | `FW-001` Inbound deny to a sensitive service port | match | 9 | 2026-12-20T09:10:04Z | `src_ip`=`198.51.100.23` |
