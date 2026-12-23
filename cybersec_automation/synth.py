"""Deterministic synthetic security-event generator.

Every generated record is explicitly marked ``synthetic: true`` and only uses
documentation-reserved addresses (RFC 5737 TEST-NET ranges, RFC 1918 private
space) and the reserved ``example.com`` domains. Several records deliberately
carry fake secrets so the redaction stage can be demonstrated end to end.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

UTC = timezone.utc

DEFAULT_BASE_TIME = datetime(2026, 12, 20, 9, 0, 0, tzinfo=UTC)

EXTERNAL_IPS = ("203.0.113.44", "198.51.100.23", "192.0.2.77", "203.0.113.201")
INTERNAL_HOSTS = (
    "ws-001.example.com",
    "ws-014.example.com",
    "ws-027.example.com",
    "srv-dc01.example.com",
    "srv-db01.example.com",
    "srv-files01.example.com",
)
INTERNAL_IPS = ("10.10.0.20", "10.10.5.31", "10.10.5.44", "10.10.9.12")
USERS = ("alice", "bob", "carol", "dave", "svc_backup", "admin")
SERVICES = ("sso", "vpn", "ssh", "rdp", "mfa")
SUSPICIOUS_PROCESSES = ("mimikatz_sim", "rclone_sim", "psexec_sim", "nc_sim")

# Well-known documentation placeholder values; not real credentials.
FAKE_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
FAKE_PASSWORD = "Exfil#2026"
FAKE_API_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


class SyntheticGenerator:
    def __init__(
        self,
        seed: int = 7,
        base_time: Optional[datetime] = None,
        duplicate_ratio: float = 0.08,
    ):
        self.random = random.Random(seed)
        self.base_time = base_time or DEFAULT_BASE_TIME
        if self.base_time.tzinfo is None:
            self.base_time = self.base_time.replace(tzinfo=UTC)
        self.duplicate_ratio = max(0.0, min(0.5, duplicate_ratio))
        self._records: List[Dict[str, Any]] = []

    # ------------------------------------------------------------- primitives
    def _ts(self, offset_seconds: float) -> str:
        moment = self.base_time + timedelta(seconds=offset_seconds)
        return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

    def auth(
        self,
        offset: float,
        *,
        user: str,
        result: str,
        src: str,
        service: str = "sso",
        privileged: bool = False,
        message: Optional[str] = None,
    ) -> Dict[str, Any]:
        record = {
            "synthetic": True,
            "vendor": "synthetic-idp",
            "product": "sso",
            "ts": self._ts(offset),
            "user": user,
            "result": result,
            "service": service,
            "method": "mfa" if service == "mfa" else "password",
            "src": src,
            "src_port": self.random.randint(30000, 61000),
            "host": self.random.choice(INTERNAL_HOSTS),
            "country": "ZZ",
            "is_admin": privileged,
            "role": "admin" if privileged else "user",
            "message": message
            or f"authentication {result} for {user}@example.com via {service}",
            "severity": "low" if result == "success" else "medium",
        }
        self._records.append(record)
        return record

    def edr(
        self,
        offset: float,
        *,
        action: str,
        host: str,
        user: str,
        process: str,
        cmdline: Optional[str] = None,
        dst_ip: Optional[str] = None,
        dst_port: Optional[int] = None,
        bytes_out: Optional[int] = None,
        category: str = "process",
        message: Optional[str] = None,
        mitre: Optional[List[str]] = None,
        severity: Optional[str] = None,
    ) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "synthetic": True,
            "@timestamp": self._ts(offset),
            "event": {
                "category": category,
                "action": action,
                "outcome": "success",
                "module": "endpoint",
            },
            "host": {"name": host, "os": {"name": "Windows 11"}, "criticality": "high"},
            "user": {"name": user, "type": "human"},
            "process": {
                "name": process,
                "command_line": cmdline,
                "hash": {"sha256": "0" * 64},
                "parent": {"name": "explorer.exe"},
            },
            "message": message or f"process {process} started on {host}",
            "tags": ["endpoint"],
        }
        if dst_ip:
            record["destination"] = {"ip": dst_ip, "port": dst_port}
            record["source"] = {"ip": self.random.choice(INTERNAL_IPS)}
        if bytes_out:
            record["network"] = {"bytes_out": bytes_out, "protocol": "tcp", "direction": "outbound"}
        if mitre:
            record["threat"] = {"technique": {"id": mitre}}
        if severity:
            record["event"]["severity"] = severity
        self._records.append(record)
        return record

    def firewall(
        self,
        offset: float,
        *,
        src_ip: str,
        dst_ip: str,
        dport: int,
        verdict: str,
        proto: str = "tcp",
        size: int = 1200,
        rule: str = "edge-default",
    ) -> Dict[str, Any]:
        record = {
            "synthetic": True,
            "vendor": "synthetic-fw",
            "product": "edge-firewall",
            "time": self._ts(offset),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dport": dport,
            "proto": proto,
            "verdict": verdict,
            "bytes": size,
            "rule": rule,
            "device": "fw-edge-01.example.com",
            "severity": "low" if verdict == "allow" else "medium",
        }
        self._records.append(record)
        return record

    def cloud(
        self,
        offset: float,
        *,
        event_name: str,
        user: str,
        src_ip: str,
        privileged: bool = False,
        request_parameters: Optional[Dict[str, Any]] = None,
        error_code: Optional[str] = None,
    ) -> Dict[str, Any]:
        record = {
            "synthetic": True,
            "eventTime": self._ts(offset),
            "eventName": event_name,
            "eventSource": "iam.amazonaws.com" if "Role" in event_name else "cloudtrail.amazonaws.com",
            "awsRegion": "us-east-1",
            "sourceIPAddress": src_ip,
            "userIdentity": {
                "type": "Root" if privileged else "IAMUser",
                "userName": user,
            },
            "userAgent": "synthetic-console",
            "requestParameters": request_parameters or {},
            "severity": "high" if privileged else "medium",
        }
        if error_code:
            record["errorCode"] = error_code
            record["errorMessage"] = "synthetic failure"
        self._records.append(record)
        return record

    def ids(
        self,
        offset: float,
        *,
        signature: str,
        src: str,
        dst: str,
        dport: int,
        severity: str = "medium",
        mitre: Optional[List[str]] = None,
        payload: Optional[str] = None,
    ) -> Dict[str, Any]:
        record = {
            "synthetic": True,
            "alert_time": self._ts(offset),
            "signature": signature,
            "sig_id": f"1:{self.random.randint(100000, 999999)}",
            "sensor": "ids-sensor-01.example.com",
            "severity": severity,
            "src": src,
            "dest": dst,
            "dport": dport,
            "proto": "tcp",
            "category": "attempted-recon",
            "mitre": mitre or [],
            "payload": payload,
        }
        self._records.append(record)
        return record

    # --------------------------------------------------------------- scenarios
    def _benign(self, start: float, count: int) -> None:
        for index in range(count):
            offset = start + index * 45
            user = self.random.choice(USERS)
            host = self.random.choice(INTERNAL_HOSTS)
            kind = index % 4
            if kind == 0:
                self.auth(
                    offset,
                    user=user,
                    result="success",
                    src=self.random.choice(INTERNAL_IPS),
                    service=self.random.choice(("sso", "vpn")),
                )
            elif kind == 1:
                self.edr(
                    offset,
                    action="start",
                    host=host,
                    user=user,
                    process=self.random.choice(("chrome.exe", "outlook.exe", "code.exe")),
                    category="process",
                )
            elif kind == 2:
                self.firewall(
                    offset,
                    src_ip=self.random.choice(INTERNAL_IPS),
                    dst_ip="203.0.113.10",
                    dport=443,
                    verdict="allow",
                )
            else:
                self.cloud(
                    offset,
                    event_name="DescribeInstances",
                    user=user,
                    src_ip=self.random.choice(INTERNAL_IPS),
                )

    def brute_force(self) -> None:
        attacker = "203.0.113.44"
        for attempt in range(8):
            self.auth(
                0 + attempt * 40,
                user="alice",
                result="failure",
                src=attacker,
                service="vpn",
                message=f"failed VPN login for alice@example.com from {attacker}",
            )
        self.auth(320, user="alice", result="success", src=attacker, service="vpn")
        self.auth(360, user="admin", result="failure", src=attacker, service="mfa")
        self.auth(400, user="admin", result="success", src=attacker, service="vpn", privileged=True)

    def port_scan(self) -> None:
        scanner = "198.51.100.23"
        target = "10.10.0.20"
        ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 8080, 8443, 9200]
        for index, port in enumerate(ports):
            self.firewall(
                600 + index * 4,
                src_ip=scanner,
                dst_ip=target,
                dport=port,
                verdict="deny",
                rule="edge-deny-inbound",
            )
        self.ids(
            690,
            signature="Synthetic port sweep detected",
            src=scanner,
            dst=target,
            dport=445,
            severity="medium",
            mitre=["T1046"],
        )

    def lateral_movement(self) -> None:
        self.auth(
            900,
            user="svc_backup",
            result="failure",
            src="10.10.5.31",
            service="rdp",
            message="failed RDP login for svc_backup@example.com",
        )
        self.auth(940, user="svc_backup", result="success", src="10.10.5.31", service="rdp")
        self.edr(
            980,
            action="start",
            host="srv-dc01.example.com",
            user="svc_backup",
            process="psexec_sim",
            cmdline="psexec_sim \\\\srv-dc01 -s cmd.exe",
            category="process",
            mitre=["T1021"],
            severity="high",
            message="remote service creation detected on srv-dc01",
        )
        self.edr(
            1020,
            action="network_connection",
            host="srv-dc01.example.com",
            user="svc_backup",
            process="psexec_sim",
            dst_ip="10.10.0.20",
            dst_port=445,
            category="network",
            mitre=["T1021"],
            severity="high",
        )
        self.firewall(
            1040,
            src_ip="10.10.5.31",
            dst_ip="10.10.0.20",
            dport=445,
            verdict="allow",
            rule="internal-lateral",
        )

    def data_exfiltration(self) -> None:
        self.edr(
            1200,
            action="start",
            host="ws-014.example.com",
            user="dave",
            process="rclone_sim",
            cmdline=f"rclone_sim copy /data remote:exfil --password={FAKE_PASSWORD}",
            category="process",
            mitre=["T1567"],
            severity="high",
            message="bulk transfer utility started with inline credentials",
        )
        self.edr(
            1260,
            action="network_connection",
            host="ws-014.example.com",
            user="dave",
            process="rclone_sim",
            dst_ip="203.0.113.201",
            dst_port=443,
            bytes_out=120_000_000,
            category="network",
            mitre=["T1567"],
            severity="high",
        )
        self.cloud(
            1300,
            event_name="GetSecretValue",
            user="dave",
            src_ip="203.0.113.201",
            request_parameters={"secretId": "prod/payments/db", "token": FAKE_API_TOKEN},
        )

    def privilege_escalation(self) -> None:
        self.cloud(
            1500,
            event_name="AttachRolePolicy",
            user="bob",
            src_ip="192.0.2.77",
            request_parameters={"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        )
        self.cloud(
            1540,
            event_name="CreateAccessKey",
            user="bob",
            src_ip="192.0.2.77",
            request_parameters={"accessKeyId": FAKE_AWS_KEY, "password": FAKE_PASSWORD},
        )
        self.edr(
            1580,
            action="credential_access",
            host="ws-027.example.com",
            user="bob",
            process="mimikatz_sim",
            category="credential_access",
            mitre=["T1003"],
            severity="critical",
            message="credential dumping tool observed accessing lsass",
        )

    def defense_evasion(self) -> None:
        self.cloud(1800, event_name="DeleteTrail", user="carol", src_ip="198.51.100.23")
        self.cloud(1840, event_name="StopLogging", user="carol", src_ip="198.51.100.23")

    def generate(self, scenario: str = "mixed", count: int = 80) -> List[Dict[str, Any]]:
        scenario = scenario.strip().lower()
        self._records = []
        builders = {
            "brute_force": self.brute_force,
            "port_scan": self.port_scan,
            "lateral_movement": self.lateral_movement,
            "data_exfiltration": self.data_exfiltration,
            "privilege_escalation": self.privilege_escalation,
            "defense_evasion": self.defense_evasion,
        }
        if scenario == "benign":
            self._benign(0, max(count, 1))
        elif scenario == "mixed":
            self._benign(0, max(12, count // 4))
            for name in (
                "brute_force",
                "port_scan",
                "lateral_movement",
                "data_exfiltration",
                "privilege_escalation",
                "defense_evasion",
            ):
                builders[name]()
            self._benign(2400, max(8, count // 6))
        elif scenario in builders:
            builders[scenario]()
            self._benign(2400, max(6, count // 5))
        else:
            raise ValueError(
                f"unknown scenario {scenario!r}; choose from "
                "mixed, benign, brute_force, port_scan, lateral_movement, "
                "data_exfiltration, privilege_escalation, defense_evasion"
            )

        missing = count - len(self._records)
        if missing > 0:
            self._benign(4000, missing)

        records = sorted(self._records, key=lambda item: _record_time(item))
        records = self._add_duplicates(records)
        return records

    def _add_duplicates(self, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not records or self.duplicate_ratio <= 0:
            return records
        target = int(round(len(records) * self.duplicate_ratio))
        candidates = [
            item
            for item in records
            if item.get("ts") or item.get("@timestamp") or item.get("time") or item.get("eventTime")
        ]
        if not candidates:
            return records
        for _ in range(target):
            source = self.random.choice(candidates)
            copy = _deep_copy(source)
            shift = self.random.randint(1, 240)
            _shift_timestamp(copy, shift)
            records.append(copy)
        records.sort(key=lambda item: _record_time(item))
        return records


def _record_time(record: Dict[str, Any]) -> str:
    for key in ("ts", "@timestamp", "time", "eventTime", "alert_time"):
        if key in record:
            return str(record[key])
    return ""


def _deep_copy(value: Any) -> Any:
    import copy

    return copy.deepcopy(value)


def _shift_timestamp(record: Dict[str, Any], seconds: int) -> None:
    for key in ("ts", "@timestamp", "time", "eventTime", "alert_time"):
        if key not in record:
            continue
        try:
            moment = datetime.strptime(str(record[key]), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        except ValueError:
            continue
        record[key] = (moment + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_events(
    scenario: str = "mixed",
    count: int = 80,
    seed: int = 7,
    duplicate_ratio: float = 0.08,
    base_time: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    generator = SyntheticGenerator(seed=seed, base_time=base_time, duplicate_ratio=duplicate_ratio)
    return generator.generate(scenario=scenario, count=count)


SCENARIOS = (
    "mixed",
    "benign",
    "brute_force",
    "port_scan",
    "lateral_movement",
    "data_exfiltration",
    "privilege_escalation",
    "defense_evasion",
)
