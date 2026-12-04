import subprocess

import packet_capture
from packet_capture import CaptureManager, CaptureStart, list_interfaces


def test_list_interfaces_parses_linux_and_windows_entries(monkeypatch):
    sample_output = (
        "1. eth0\n"
        "2. any (Pseudo-device that captures on all interfaces)\n"
        "3. lo (Loopback)\n"
        "4. \\Device\\NPF_{1234} (Wi-Fi)\n"
    )
    monkeypatch.setattr(
        packet_capture.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, stdout=sample_output, stderr=""),
    )

    interfaces = list_interfaces(tshark_path="/usr/bin/tshark")
    assert len(interfaces) == 4
    assert interfaces[0].device == "eth0"
    assert interfaces[0].label == "eth0"
    assert interfaces[1].device == "any"
    assert interfaces[1].label == "Pseudo-device that captures on all interfaces  [any]"
    assert interfaces[2].device == "lo"
    assert interfaces[3].device == "\\Device\\NPF_{1234}"


def test_friendly_capture_error_gives_linux_hint_for_dumpcap(monkeypatch):
    monkeypatch.setattr(packet_capture.os, "name", "posix")
    monkeypatch.setattr(packet_capture, "linux_capture_permission_hint", lambda: "Add user to wireshark group.")

    msg = CaptureManager._friendly_capture_error("tshark: Couldn't run /usr/bin/dumpcap in child process: Permission denied")
    assert "dumpcap" in msg.lower()
    assert "wireshark group" in msg
    assert "Permission denied" in msg


def test_linux_capture_permission_hint_distinguishes_inactive_session_group(monkeypatch):
    monkeypatch.setattr(packet_capture.os, "name", "posix")
    monkeypatch.setattr(packet_capture, "_current_posix_username", lambda: "parrot")
    monkeypatch.setattr(packet_capture, "_linux_wireshark_group_state", lambda: (False, True, False))

    hint = packet_capture.linux_capture_permission_hint()
    assert "already in the 'wireshark' group" in hint
    assert "sg wireshark" in hint
    assert packet_capture.has_active_wireshark_group() is False


def test_linux_capture_permission_hint_when_not_in_group_db(monkeypatch):
    monkeypatch.setattr(packet_capture.os, "name", "posix")
    monkeypatch.setattr(packet_capture, "_current_posix_username", lambda: "parrot")
    monkeypatch.setattr(packet_capture, "_linux_wireshark_group_state", lambda: (False, False, False))

    hint = packet_capture.linux_capture_permission_hint()
    assert "user 'parrot' is not in the 'wireshark' group" in hint
    assert "usermod -aG wireshark parrot" in hint


def test_linux_capture_permission_hint_when_group_active(monkeypatch):
    monkeypatch.setattr(packet_capture.os, "name", "posix")
    monkeypatch.setattr(packet_capture, "_current_posix_username", lambda: "parrot")
    monkeypatch.setattr(packet_capture, "_linux_wireshark_group_state", lambda: (False, True, True))

    hint = packet_capture.linux_capture_permission_hint()
    assert "active for 'parrot'" in hint
    assert "dumpcap" in hint
    assert packet_capture.has_active_wireshark_group() is True


def test_refresh_live_packet_count_uses_capinfos_when_available(tmp_path, monkeypatch):
    pcap = tmp_path / "capture_test.pcapng"
    pcap.write_bytes(b"dummy")

    monkeypatch.setattr(packet_capture, "find_capinfos", lambda: "/usr/bin/capinfos")
    manager = CaptureManager(tmp_path, tshark_path="/usr/bin/tshark")
    from datetime import datetime

    manager.capture_start = CaptureStart(pcap, datetime.now().astimezone(), "eth0")

    monkeypatch.setattr(
        packet_capture.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout="File name: capture_test.pcapng\nNumber of packets:   42\n", stderr=""
        ),
    )
    assert manager.refresh_live_packet_count() == 42

