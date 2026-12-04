import pandas as pd

from report_generator import generate_pdf_report, packets_csv_bytes, alerts_csv_bytes


def test_pdf_and_csv_exports_are_generated_from_input_data():
    packets = pd.DataFrame([{
        "frame_number": "1", "timestamp": "2026-12-01 10:00:00", "length": 60,
        "src_ip": "192.0.2.1", "dst_ip": "198.51.100.2", "base_protocol": "UDP",
        "is_dns": True,
    }])
    alerts = pd.DataFrame(columns=["alert_type", "source_ip", "destination_ip", "timestamp", "severity", "reason", "evidence"])
    pdf = generate_pdf_report(packets, alerts, {"file_name": "unit-test.pcapng", "capture_mode": "Test", "total_packets": 1})
    assert pdf.startswith(b"%PDF")
    assert b"frame_number" in packets_csv_bytes(packets)
    assert b"alert_type" in alerts_csv_bytes(alerts)
