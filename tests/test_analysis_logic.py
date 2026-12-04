import pandas as pd

from analyzer import protocol_statistics, top_ip_addresses
from threat_detection import DetectionThresholds, detect_suspicious_activity


def make_packets(rows):
    columns = [
        "timestamp", "length", "src_ip", "dst_ip", "base_protocol", "dst_port",
        "src_port", "tcp_syn", "tcp_ack", "is_dns", "dns_is_response",
        "dns_query_name", "dns_query_type", "icmp_type", "icmp_code",
    ]
    return pd.DataFrame(rows, columns=columns)


def test_protocol_statistics_count_dns_as_overlapping_layer():
    packets = make_packets([
        ["2026-12-01 10:00:00", 60, "10.0.0.1", "8.8.8.8", "UDP", "53", "53000", False, False, True, False, "example.org", "1", "", ""],
        ["2026-12-01 10:00:01", 70, "10.0.0.1", "1.1.1.1", "TCP", "443", "53001", True, False, False, False, "", "", "", ""],
        ["2026-12-01 10:00:02", 80, "10.0.0.2", "10.0.0.1", "ICMP", "", "", False, False, False, False, "", "", "8", "0"],
    ])
    stats = protocol_statistics(packets)
    assert stats == {"total": 3, "tcp": 1, "udp": 1, "icmp": 1, "dns": 1, "other": 0}


def test_top_ip_addresses_returns_frequency_order():
    packets = make_packets([
        ["2026-12-01", 60, "10.0.0.1", "8.8.8.8", "UDP", "53", "1", False, False, True, False, "x", "1", "", ""],
        ["2026-12-01", 60, "10.0.0.1", "8.8.4.4", "UDP", "53", "2", False, False, True, False, "y", "1", "", ""],
        ["2026-12-01", 60, "10.0.0.2", "8.8.8.8", "UDP", "53", "3", False, False, True, False, "z", "1", "", ""],
    ])
    result = top_ip_addresses(packets, "src_ip")
    assert result.iloc[0]["ip_address"] == "10.0.0.1"
    assert int(result.iloc[0]["packet_count"]) == 2


def test_port_scan_alert_has_destination_and_packet_evidence():
    rows = []
    for port in range(1000, 1015):
        rows.append(["2026-12-01 10:00:05", 60, "192.0.2.10", "198.51.100.20", "TCP", str(port), "50000", True, False, False, False, "", "", "", ""])
    packets = make_packets(rows)
    thresholds = DetectionThresholds(unique_destination_ports=15, dns_queries_per_source=999, icmp_packets_per_source=999, repeated_syn_attempts=999, source_bytes=99999999)
    alerts = detect_suspicious_activity(packets, thresholds)
    assert len(alerts) == 1
    assert alerts.iloc[0]["alert_type"] == "Port-scan pattern"
    assert alerts.iloc[0]["source_ip"] == "192.0.2.10"
    assert alerts.iloc[0]["destination_ip"] == "198.51.100.20"
    assert "15 unique destination ports" in alerts.iloc[0]["evidence"]


def test_dns_query_alert_excludes_responses():
    rows = []
    for i in range(5):
        rows.append([f"2026-12-01 10:00:0{i}", 75, "192.0.2.4", "192.0.2.53", "UDP", "53", "53000", False, False, True, False, f"host{i}.example", "1", "", ""])
    for i in range(4):
        rows.append([f"2026-12-01 10:00:1{i}", 90, "192.0.2.53", "192.0.2.4", "UDP", "53000", "53", False, False, True, True, "host.example", "1", "", ""])
    packets = make_packets(rows)
    thresholds = DetectionThresholds(unique_destination_ports=999, dns_queries_per_source=5, icmp_packets_per_source=999, repeated_syn_attempts=999, source_bytes=99999999)
    alerts = detect_suspicious_activity(packets, thresholds)
    dns_alerts = alerts[alerts["alert_type"] == "High DNS query volume"]
    assert len(dns_alerts) == 1
    assert dns_alerts.iloc[0]["source_ip"] == "192.0.2.4"
    assert "5 DNS query packets" in dns_alerts.iloc[0]["evidence"]


def test_empty_capture_has_no_alerts():
    empty = make_packets([])
    alerts = detect_suspicious_activity(empty)
    assert alerts.empty
    assert "alert_type" in alerts.columns


def test_icmp_volume_rule():
    rows = [
        [f"2026-12-01 10:00:0{i}", 64, "192.0.2.20", "192.0.2.1", "ICMP", "", "", False, False, False, False, "", "", "8", "0"]
        for i in range(3)
    ]
    packets = make_packets(rows)
    thresholds = DetectionThresholds(unique_destination_ports=999, dns_queries_per_source=999, icmp_packets_per_source=3, repeated_syn_attempts=999, source_bytes=99999999)
    alerts = detect_suspicious_activity(packets, thresholds)
    assert "High ICMP volume" in set(alerts["alert_type"])


def test_repeated_syn_rule():
    rows = [
        [f"2026-12-01 10:00:0{i}", 60, "192.0.2.30", "198.51.100.30", "TCP", "22", "50000", True, False, False, False, "", "", "", ""]
        for i in range(4)
    ]
    packets = make_packets(rows)
    thresholds = DetectionThresholds(unique_destination_ports=999, dns_queries_per_source=999, icmp_packets_per_source=999, repeated_syn_attempts=4, source_bytes=99999999)
    alerts = detect_suspicious_activity(packets, thresholds)
    assert "Repeated TCP connection attempts" in set(alerts["alert_type"])


def test_high_source_volume_rule():
    rows = [
        [f"2026-12-01 10:00:0{i}", 100, "192.0.2.40", "198.51.100.40", "UDP", "9000", "50000", False, False, False, False, "", "", "", ""]
        for i in range(3)
    ]
    packets = make_packets(rows)
    thresholds = DetectionThresholds(unique_destination_ports=999, dns_queries_per_source=999, icmp_packets_per_source=999, repeated_syn_attempts=999, source_bytes=300)
    alerts = detect_suspicious_activity(packets, thresholds)
    assert "High source traffic volume" in set(alerts["alert_type"])


def test_port_fanout_is_evaluated_per_destination():
    rows = []
    for port in range(1000, 1008):
        rows.append(["2026-12-01 10:00:05", 60, "192.0.2.50", "198.51.100.1", "TCP", str(port), "50000", True, False, False, False, "", "", "", ""])
    for port in range(2000, 2007):
        rows.append(["2026-12-01 10:00:05", 60, "192.0.2.50", "198.51.100.2", "TCP", str(port), "50000", True, False, False, False, "", "", "", ""])
    packets = make_packets(rows)
    thresholds = DetectionThresholds(unique_destination_ports=15, dns_queries_per_source=999, icmp_packets_per_source=999, repeated_syn_attempts=999, source_bytes=99999999)
    alerts = detect_suspicious_activity(packets, thresholds)
    assert not (alerts["alert_type"] == "Port-scan pattern").any()


def test_time_window_rules_skip_packets_without_timestamps():
    rows = [
        ["", 100, "192.0.2.60", "198.51.100.60", "UDP", "9000", "50000", False, False, False, False, "", "", "", ""]
        for _ in range(5)
    ]
    packets = make_packets(rows)
    thresholds = DetectionThresholds(unique_destination_ports=3, dns_queries_per_source=3, icmp_packets_per_source=3, repeated_syn_attempts=3, source_bytes=100)
    assert detect_suspicious_activity(packets, thresholds).empty
