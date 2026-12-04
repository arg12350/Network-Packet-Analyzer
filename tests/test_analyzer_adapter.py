from datetime import datetime
from pathlib import Path
import sys
import types

from analyzer import analyze_capture


class FakeLayer:
    def __init__(self, values):
        self.values = values

    def get_field_value(self, name):
        return self.values.get(name)


class FakePacket:
    def __init__(self):
        self.frame_info = FakeLayer({"number": "7", "len": "74"})
        self.ip = FakeLayer({"src": "192.0.2.5", "dst": "198.51.100.8"})
        self.tcp = FakeLayer({"srcport": "51515", "dstport": "443", "flags": "0x0012", "flags_syn": "1", "flags_ack": "1"})
        self.sniff_time = datetime(2026, 12, 1, 10, 15, 0)
        self.length = "74"
        self.highest_layer = "TLS"
        self.info = "51515 -> 443 [SYN, ACK]"


class FakeCapture(list):
    def close(self):
        pass


def test_analyzer_extracts_tcp_metadata_from_pyshark_capture(tmp_path, monkeypatch):
    fake_module = types.SimpleNamespace(FileCapture=lambda **kwargs: FakeCapture([FakePacket()]))
    monkeypatch.setitem(sys.modules, "pyshark", fake_module)
    path = tmp_path / "one-packet.pcapng"
    path.write_bytes(b"not-used-by-the-stub")

    result = analyze_capture(path, tshark_path="tshark.exe", capture_mode="Test")
    row = result.packets.iloc[0]
    assert row["frame_number"] == "7"
    assert row["src_ip"] == "192.0.2.5"
    assert row["dst_ip"] == "198.51.100.8"
    assert row["src_port"] == "51515"
    assert row["dst_port"] == "443"
    assert bool(row["tcp_syn"]) is True
    assert bool(row["tcp_ack"]) is True
    assert int(row["length"]) == 74
    assert result.capture_info["total_packets"] == 1


def test_analyzer_decodes_udp_dns_and_icmp_without_missing_layer_errors(tmp_path, monkeypatch):
    class UdpDnsPacket(FakePacket):
        def __init__(self):
            super().__init__()
            del self.tcp
            self.udp = FakeLayer({"srcport": "53000", "dstport": "53"})
            self.dns = FakeLayer({
                "qry_name": "example.org",
                "qry_type": "1",
                "flags_response": "0",
                "a": "203.0.113.8",
            })
            self.highest_layer = "DNS"
            self.info = "Standard query A example.org"

    class IcmpPacket(FakePacket):
        def __init__(self):
            super().__init__()
            del self.tcp
            self.icmp = FakeLayer({"type": "8", "code": "0"})
            self.highest_layer = "ICMP"
            self.info = "Echo (ping) request"

    fake_module = types.SimpleNamespace(FileCapture=lambda **kwargs: FakeCapture([UdpDnsPacket(), IcmpPacket()]))
    monkeypatch.setitem(sys.modules, "pyshark", fake_module)
    path = tmp_path / "udp-dns-icmp.pcapng"
    path.write_bytes(b"fixture")

    result = analyze_capture(path, tshark_path="tshark.exe")
    dns_row = result.packets[result.packets["is_dns"]].iloc[0]
    icmp_row = result.packets[result.packets["base_protocol"] == "ICMP"].iloc[0]
    assert dns_row["base_protocol"] == "UDP"
    assert dns_row["src_port"] == "53000"
    assert dns_row["dst_port"] == "53"
    assert dns_row["dns_query_name"] == "example.org"
    assert dns_row["dns_query_type"] == "A (1)"
    assert dns_row["dns_response_info"] == "A: 203.0.113.8"
    assert icmp_row["icmp_type"] == "8"
    assert icmp_row["icmp_code"] == "0"
    assert not bool(icmp_row["is_dns"])


def test_analyzer_handles_capture_without_dns_or_icmp(tmp_path, monkeypatch):
    fake_module = types.SimpleNamespace(FileCapture=lambda **kwargs: FakeCapture([FakePacket()]))
    monkeypatch.setitem(sys.modules, "pyshark", fake_module)
    path = tmp_path / "tcp-only.pcap"
    path.write_bytes(b"fixture")

    result = analyze_capture(path, tshark_path="tshark.exe")
    from analyzer import protocol_statistics
    stats = protocol_statistics(result.packets)
    assert stats["tcp"] == 1
    assert stats["dns"] == 0
    assert stats["icmp"] == 0


def test_analyzer_runs_inside_worker_thread_with_dns_resolution_disabled(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    captured_kwargs = {}

    def fake_file_capture(**kwargs):
        captured_kwargs.update(kwargs)
        return FakeCapture([FakePacket()])

    fake_module = types.SimpleNamespace(FileCapture=fake_file_capture)
    monkeypatch.setitem(sys.modules, "pyshark", fake_module)
    path = tmp_path / "threaded.pcapng"
    path.write_bytes(b"fixture")

    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(analyze_capture, path, "/usr/bin/tshark").result()

    assert result.capture_info["total_packets"] == 1
    assert captured_kwargs.get("custom_parameters") == ["-n"]
    assert captured_kwargs.get("eventloop") is not None
