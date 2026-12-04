"""Packet decoding and normalization using PyShark/TShark.

Only packet metadata needed for this educational monitor is retained. Packet
payload bytes are not exported to the dashboard or reports.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import asyncio
import os
from typing import Any, Iterable

import pandas as pd

DNS_TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 65: "HTTPS", 255: "ANY",
}

PACKET_COLUMNS = [
    "frame_number", "timestamp", "length", "src_ip", "dst_ip",
    "base_protocol", "transport_protocol", "src_port", "dst_port",
    "tcp_flags", "tcp_syn", "tcp_ack", "icmp_type", "icmp_code",
    "is_dns", "dns_query_name", "dns_query_type", "dns_is_response",
    "dns_response_info", "info",
]


@dataclass
class AnalysisResult:
    packets: pd.DataFrame
    capture_info: dict[str, Any]


def _get_layer(packet: Any, layer_name: str) -> Any | None:
    try:
        return getattr(packet, layer_name)
    except (AttributeError, KeyError, IndexError):
        return None


def _field(layer: Any | None, field_name: str, default: str = "") -> str:
    if layer is None:
        return default
    try:
        value = layer.get_field_value(field_name)
    except Exception:
        try:
            value = getattr(layer, field_name)
        except Exception:
            value = default
    if value is None:
        return default
    if isinstance(value, (list, tuple)):
        return ", ".join(str(v) for v in value if v is not None)
    return str(value)


def _truthy_flag(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "set"}


def _dns_query_type(dns_layer: Any | None) -> str:
    raw = _field(dns_layer, "qry_type")
    if not raw:
        return ""
    try:
        number = int(raw, 0)
        name = DNS_TYPE_NAMES.get(number)
        return f"{name} ({number})" if name else raw
    except ValueError:
        return raw


def _extract_response_info(dns_layer: Any | None) -> str:
    parts: list[str] = []
    for field_name in ("a", "aaaa", "cname", "mx", "ns", "ptr", "txt"):
        value = _field(dns_layer, field_name)
        if value and value not in parts:
            parts.append(f"{field_name.upper()}: {value}")
    return "; ".join(parts)


def _packet_to_record(packet: Any) -> dict[str, Any]:
    frame = _get_layer(packet, "frame_info")
    ip = _get_layer(packet, "ip")
    ipv6 = _get_layer(packet, "ipv6")
    arp = _get_layer(packet, "arp")
    tcp = _get_layer(packet, "tcp")
    udp = _get_layer(packet, "udp")
    icmp = _get_layer(packet, "icmp")
    if icmp is None:
        icmp = _get_layer(packet, "icmpv6")
    dns = _get_layer(packet, "dns")

    src_ip = _field(ip, "src") or _field(ipv6, "src") or _field(arp, "src_proto_ipv4")
    dst_ip = _field(ip, "dst") or _field(ipv6, "dst") or _field(arp, "dst_proto_ipv4")
    if tcp is not None:
        base_protocol = "TCP"
        transport_protocol = "TCP"
        src_port, dst_port = _field(tcp, "srcport"), _field(tcp, "dstport")
    elif udp is not None:
        base_protocol = "UDP"
        transport_protocol = "UDP"
        src_port, dst_port = _field(udp, "srcport"), _field(udp, "dstport")
    elif icmp is not None:
        base_protocol = "ICMP"
        transport_protocol = "ICMPv6" if _get_layer(packet, "icmpv6") is not None else "ICMP"
        src_port, dst_port = "", ""
    else:
        base_protocol = str(getattr(packet, "highest_layer", "OTHER") or "OTHER").upper()
        transport_protocol = base_protocol
        src_port, dst_port = "", ""

    frame_number = _field(frame, "number")
    length = _field(frame, "len") or str(getattr(packet, "length", "") or "")
    try:
        length_value: int | None = int(float(length))
    except (TypeError, ValueError):
        length_value = None

    timestamp = ""
    try:
        sniff_time = getattr(packet, "sniff_time", None)
        timestamp = sniff_time.isoformat(sep=" ", timespec="milliseconds") if sniff_time else ""
    except Exception:
        timestamp = _field(frame, "time")

    flags = _field(tcp, "flags")
    syn_raw = _field(tcp, "flags_syn")
    ack_raw = _field(tcp, "flags_ack")
    try:
        flags_number = int(flags, 0) if flags else 0
    except ValueError:
        flags_number = 0
    tcp_syn = _truthy_flag(syn_raw) if syn_raw else bool(flags_number & 0x02)
    tcp_ack = _truthy_flag(ack_raw) if ack_raw else bool(flags_number & 0x10)

    is_dns = dns is not None
    dns_response = _field(dns, "flags_response")
    info = ""
    try:
        info = str(getattr(packet, "info", "") or "")
    except Exception:
        pass

    return {
        "frame_number": frame_number,
        "timestamp": timestamp,
        "length": length_value,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "base_protocol": base_protocol,
        "transport_protocol": transport_protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_flags": flags,
        "tcp_syn": bool(tcp_syn),
        "tcp_ack": bool(tcp_ack),
        "icmp_type": _field(icmp, "type"),
        "icmp_code": _field(icmp, "code"),
        "is_dns": bool(is_dns),
        "dns_query_name": _field(dns, "qry_name"),
        "dns_query_type": _dns_query_type(dns),
        "dns_is_response": _truthy_flag(dns_response),
        "dns_response_info": _extract_response_info(dns),
        "info": info,
    }


def analyze_capture(
    capture_path: str | Path,
    tshark_path: str | None = None,
    capture_mode: str = "Uploaded capture",
    interface: str = "",
) -> AnalysisResult:
    """Read PCAP/PCAPNG with PyShark and return normalized packet metadata."""
    path = Path(capture_path).expanduser().resolve()
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Capture file was not found: {path}")
    if path.stat().st_size == 0:
        raise ValueError("The capture file is empty. Capture traffic first or choose another file.")

    try:
        import pyshark
    except ImportError as exc:
        raise RuntimeError("PyShark is not installed. Run: python -m pip install -r requirements.txt") from exc

    records: list[dict[str, Any]] = []
    skipped_packets = 0
    first_timestamp: datetime | None = None
    last_timestamp: datetime | None = None
    capture = None
    created_loop: asyncio.AbstractEventLoop | None = None
    try:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            # PyShark relies on an active thread event loop; background worker
            # threads (e.g. ThreadPoolExecutor on Python 3.11-3.13 / Linux) do
            # not have one by default.
            created_loop = asyncio.new_event_loop()
            asyncio.set_event_loop(created_loop)

        capture_kwargs: dict[str, Any] = {
            "input_file": str(path),
            "keep_packets": False,
            "tshark_path": tshark_path,
            "include_raw": False,
            "custom_parameters": ["-n"],
        }
        if created_loop is not None:
            capture_kwargs["eventloop"] = created_loop

        capture = pyshark.FileCapture(**capture_kwargs)
        for packet in capture:
            try:
                record = _packet_to_record(packet)
            except Exception:
                # Keep a malformed individual frame from aborting the whole
                # trace. The skip count is recorded for report transparency.
                skipped_packets += 1
                continue
            records.append(record)
            try:
                packet_time = getattr(packet, "sniff_time", None)
                if packet_time is not None:
                    first_timestamp = packet_time if first_timestamp is None else min(first_timestamp, packet_time)
                    last_timestamp = packet_time if last_timestamp is None else max(last_timestamp, packet_time)
            except Exception:
                pass
    except Exception as exc:
        message = str(exc).strip() or exc.__class__.__name__
        lower = message.lower()
        if "tshark" in lower and ("not found" in lower or "no such file" in lower):
            binary_hint = "tshark.exe" if os.name == "nt" else "tshark"
            raise RuntimeError(f"TShark could not be started. Install Wireshark/TShark and confirm {binary_hint} is available.") from exc
        if "pcap" in lower or "capture" in lower or "malformed" in lower:
            raise RuntimeError(f"TShark could not decode this capture. Check that it is a supported PCAP/PCAPNG file. Details: {message[:500]}") from exc
        raise RuntimeError(f"Packet analysis failed: {message[:700]}") from exc
    finally:
        if capture is not None:
            try:
                capture.close()
            except Exception:
                pass
        if created_loop is not None:
            try:
                asyncio.set_event_loop(None)
            except Exception:
                pass
            try:
                if not created_loop.is_closed():
                    created_loop.close()
            except Exception:
                pass

    packets = pd.DataFrame.from_records(records, columns=PACKET_COLUMNS)
    if not packets.empty:
        packets["length"] = pd.to_numeric(packets["length"], errors="coerce").fillna(0).astype("int64")
        packets["is_dns"] = packets["is_dns"].astype(bool)
        packets["tcp_syn"] = packets["tcp_syn"].astype(bool)
        packets["tcp_ack"] = packets["tcp_ack"].astype(bool)
        packets["dns_is_response"] = packets["dns_is_response"].astype(bool)

    duration = 0.0
    if first_timestamp and last_timestamp:
        duration = max(0.0, (last_timestamp - first_timestamp).total_seconds())

    capture_info = {
        "file_name": path.name,
        "file_path": str(path),
        "file_size_bytes": path.stat().st_size,
        "capture_mode": capture_mode,
        "interface": interface,
        "analysis_time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "first_packet_time": first_timestamp.isoformat(sep=" ", timespec="milliseconds") if first_timestamp else "",
        "last_packet_time": last_timestamp.isoformat(sep=" ", timespec="milliseconds") if last_timestamp else "",
        "duration_seconds": round(duration, 3),
        "total_packets": int(len(packets)),
        "skipped_malformed_packets": int(skipped_packets),
    }
    return AnalysisResult(packets=packets, capture_info=capture_info)


def protocol_statistics(packets: pd.DataFrame) -> dict[str, int]:
    """Return counts; DNS intentionally overlaps TCP/UDP/other base protocols."""
    if packets is None or packets.empty:
        return {"total": 0, "tcp": 0, "udp": 0, "icmp": 0, "dns": 0, "other": 0}
    base = packets["base_protocol"].fillna("").str.upper()
    return {
        "total": int(len(packets)),
        "tcp": int((base == "TCP").sum()),
        "udp": int((base == "UDP").sum()),
        "icmp": int(base.isin(["ICMP", "ICMPV6"]).sum()),
        "dns": int(packets["is_dns"].fillna(False).astype(bool).sum()),
        "other": int((~base.isin(["TCP", "UDP", "ICMP", "ICMPV6"])).sum()),
    }


def top_ip_addresses(packets: pd.DataFrame, column: str, limit: int = 10) -> pd.DataFrame:
    if packets is None or packets.empty or column not in packets.columns:
        return pd.DataFrame(columns=["ip_address", "packet_count"])
    values = packets[column].fillna("").astype(str)
    values = values[values.str.len() > 0]
    if values.empty:
        return pd.DataFrame(columns=["ip_address", "packet_count"])
    result = values.value_counts().head(limit).rename_axis("ip_address").reset_index(name="packet_count")
    return result
