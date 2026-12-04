"""Passive, threshold-based indicators of potentially suspicious traffic."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import json
from typing import Any

import pandas as pd


@dataclass(frozen=True)
class DetectionThresholds:
    window_seconds: int = 60
    unique_destination_ports: int = 15
    dns_queries_per_source: int = 100
    icmp_packets_per_source: int = 50
    repeated_syn_attempts: int = 10
    source_bytes: int = 10_000_000


def load_default_thresholds(config_path: str | Path | None = None) -> DetectionThresholds:
    if config_path is None:
        config_path = Path(__file__).parent / "config" / "default_rules.json"
    try:
        data = json.loads(Path(config_path).read_text(encoding="utf-8"))
        allowed = DetectionThresholds.__dataclass_fields__.keys()
        return DetectionThresholds(**{k: int(v) for k, v in data.items() if k in allowed})
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return DetectionThresholds()


def _parse_timestamps(series: pd.Series) -> pd.Series:
    try:
        return pd.to_datetime(series, errors="coerce", utc=True, format="mixed")
    except TypeError:
        return pd.to_datetime(series, errors="coerce", utc=True)


def _time_buckets(times: pd.Series, window_seconds: int) -> pd.Series:
    # Normalize to nanoseconds before converting to int64 so pandas 2.2+/3.x
    # non-nanosecond datetime resolutions (us/ms/s) produce accurate epochs.
    epoch_ns = times.dt.as_unit("ns").astype("int64")
    seconds = epoch_ns // 1_000_000_000
    return (seconds // max(1, window_seconds)).astype(str)


def _frame_evidence(group: pd.DataFrame) -> str:
    if "frame_number" not in group.columns:
        return ""
    frame_ids = [str(value) for value in group["frame_number"].head(10).tolist() if str(value).strip()]
    return f"; sample frame numbers: {', '.join(frame_ids)}" if frame_ids else ""


def _format_time(value: Any) -> str:
    try:
        return pd.to_datetime(value, utc=True).isoformat()
    except Exception:
        return str(value or "Unknown")


def _severity(observed: int | float, threshold: int | float) -> str:
    ratio = observed / max(1, threshold)
    return "High" if ratio >= 3 else "Medium" if ratio >= 1.5 else "Low"


def _alert(alert_type: str, source: str, destination: str, timestamp: Any, severity: str, reason: str, evidence: str) -> dict[str, str]:
    return {
        "alert_type": alert_type,
        "source_ip": source or "Unknown",
        "destination_ip": destination or "-",
        "timestamp": _format_time(timestamp),
        "severity": severity,
        "reason": reason,
        "evidence": evidence,
    }


def detect_suspicious_activity(
    packets: pd.DataFrame,
    thresholds: DetectionThresholds | None = None,
) -> pd.DataFrame:
    """Inspect packet metadata and emit one evidence-backed alert per time bucket/group."""
    columns = ["alert_type", "source_ip", "destination_ip", "timestamp", "severity", "reason", "evidence"]
    if packets is None or packets.empty:
        return pd.DataFrame(columns=columns)
    cfg = thresholds or DetectionThresholds()
    df = packets.copy()
    for col in ("src_ip", "dst_ip", "base_protocol", "dst_port", "src_port", "timestamp", "length"):
        if col not in df.columns:
            df[col] = "" if col != "length" else 0
    df["src_ip"] = df["src_ip"].fillna("").astype(str)
    df["dst_ip"] = df["dst_ip"].fillna("").astype(str)
    df["base_protocol"] = df["base_protocol"].fillna("").astype(str).str.upper()
    df["dst_port"] = df["dst_port"].fillna("").astype(str)
    df["length"] = pd.to_numeric(df["length"], errors="coerce").fillna(0)
    parsed_times = _parse_timestamps(df["timestamp"])
    valid_times = parsed_times.notna()
    df = df[valid_times].copy()
    if df.empty:
        return pd.DataFrame(columns=columns)
    df["_bucket"] = _time_buckets(parsed_times[valid_times], cfg.window_seconds)
    alerts: list[dict[str, str]] = []

    # Port-sweep indicator: many different destination ports from one source
    # within one time bucket. Alerts are emitted only at the configured threshold.
    tcp_udp = df[df["base_protocol"].isin(["TCP", "UDP"]) & (df["src_ip"] != "") & (df["dst_port"] != "")]
    for (source, destination, bucket), group in tcp_udp.groupby(["src_ip", "dst_ip", "_bucket"], dropna=False):
        ports = sorted(set(p for p in group["dst_port"] if p.isdigit()))
        if len(ports) >= cfg.unique_destination_ports:
            alerts.append(_alert(
                "Port-scan pattern", source, destination or "-",
                group["timestamp"].iloc[-1], _severity(len(ports), cfg.unique_destination_ports),
                f"This source contacted {len(ports)} distinct destination ports within {cfg.window_seconds} seconds. This can be consistent with service discovery or scanning, but may also be legitimate software behavior.",
                f"{len(group)} TCP/UDP packets to {destination or 'unknown destination'}; {len(ports)} unique destination ports: {', '.join(ports[:20])}{_frame_evidence(group)}",
            ))

    # Excessive DNS query volume; responses are not counted as new queries.
    dns = df[df.get("is_dns", pd.Series(False, index=df.index)).fillna(False).astype(bool)]
    dns_queries = dns[~dns.get("dns_is_response", pd.Series(False, index=dns.index)).fillna(False).astype(bool)]
    if not dns_queries.empty:
        for (source, bucket), group in dns_queries[dns_queries["src_ip"] != ""].groupby(["src_ip", "_bucket"], dropna=False):
            count = len(group)
            if count >= cfg.dns_queries_per_source:
                names = [n for n in group.get("dns_query_name", pd.Series(dtype=str)).fillna("").astype(str).unique() if n]
                alerts.append(_alert(
                    "High DNS query volume", source, "DNS resolvers",
                    group["timestamp"].iloc[-1], _severity(count, cfg.dns_queries_per_source),
                    f"The source generated {count} DNS queries within {cfg.window_seconds} seconds. High volume can be caused by retries, applications, or automated activity.",
                    f"{count} DNS query packets; sample names: {', '.join(names[:8]) if names else 'query names not available'}{_frame_evidence(group)}",
                ))

    # ICMP rate per source.
    icmp = df[df["base_protocol"].isin(["ICMP", "ICMPV6"]) & (df["src_ip"] != "")]
    for (source, bucket), group in icmp.groupby(["src_ip", "_bucket"], dropna=False):
        count = len(group)
        if count >= cfg.icmp_packets_per_source:
            destinations = sorted(set(x for x in group["dst_ip"] if x))
            icmp_types = group["icmp_type"].head(10).fillna("").astype(str) if "icmp_type" in group else [""] * min(10, count)
            icmp_codes = group["icmp_code"].head(10).fillna("").astype(str) if "icmp_code" in group else [""] * min(10, count)
            samples = sorted(set(f"{t}/{c}" for t, c in zip(icmp_types, icmp_codes)))
            alerts.append(_alert(
                "High ICMP volume", source, ", ".join(destinations[:3]) or "-",
                group["timestamp"].iloc[-1], _severity(count, cfg.icmp_packets_per_source),
                f"The source generated {count} ICMP packets within {cfg.window_seconds} seconds. This may reflect diagnostics or unusually high echo traffic.",
                f"{count} ICMP packets; observed type/code samples: " + ", ".join(samples) + _frame_evidence(group),
            ))

    # Repeated TCP connection attempts, approximated by SYN set without ACK.
    syn_mask = df.get("tcp_syn", pd.Series(False, index=df.index)).fillna(False).astype(bool)
    ack_mask = df.get("tcp_ack", pd.Series(False, index=df.index)).fillna(False).astype(bool)
    syns = df[(df["base_protocol"] == "TCP") & syn_mask & ~ack_mask & (df["src_ip"] != "")]
    for (source, destination, port, bucket), group in syns.groupby(["src_ip", "dst_ip", "dst_port", "_bucket"], dropna=False):
        count = len(group)
        if count >= cfg.repeated_syn_attempts:
            alerts.append(_alert(
                "Repeated TCP connection attempts", source, f"{destination}:{port}",
                group["timestamp"].iloc[-1], _severity(count, cfg.repeated_syn_attempts),
                f"{count} TCP SYN packets without ACK were observed to the same destination/port within {cfg.window_seconds} seconds. Retries and normal application behavior can also produce this pattern.",
                f"{count} SYN-only packets; destination {destination}, TCP port {port}{_frame_evidence(group)}",
            ))

    # High byte volume from a single source in a time window.
    for (source, bucket), group in df[df["src_ip"] != ""].groupby(["src_ip", "_bucket"], dropna=False):
        byte_count = int(group["length"].sum())
        if byte_count >= cfg.source_bytes:
            destinations = sorted(set(x for x in group["dst_ip"] if x))
            mib = byte_count / (1024 * 1024)
            threshold_mib = cfg.source_bytes / (1024 * 1024)
            alerts.append(_alert(
                "High source traffic volume", source, ", ".join(destinations[:3]) or "-",
                group["timestamp"].iloc[-1], _severity(byte_count, cfg.source_bytes),
                f"The source sent approximately {mib:.2f} MiB in {cfg.window_seconds} seconds (threshold {threshold_mib:.2f} MiB). Large transfers and backups can be legitimate.",
                f"{len(group)} packets; summed frame length {byte_count:,} bytes{_frame_evidence(group)}",
            ))

    result = pd.DataFrame(alerts, columns=columns)
    if not result.empty:
        severity_order = pd.Categorical(result["severity"], categories=["High", "Medium", "Low"], ordered=True)
        result = result.assign(_severity_order=severity_order).sort_values(["_severity_order", "timestamp"], ascending=[True, False]).drop(columns="_severity_order").reset_index(drop=True)
    return result
