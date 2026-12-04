from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
import os
import re
import uuid
import math
import hashlib

import pandas as pd
import streamlit as st

from analyzer import analyze_capture, protocol_statistics, top_ip_addresses
from packet_capture import (
    CaptureManager,
    find_tshark,
    get_tshark_version,
    has_active_wireshark_group,
    linux_capture_permission_hint,
    list_interfaces,
)
from report_generator import generate_pdf_report, packets_csv_bytes, alerts_csv_bytes
from threat_detection import DetectionThresholds, detect_suspicious_activity, load_default_thresholds


IS_WINDOWS = os.name == "nt"
ROOT = Path(__file__).resolve().parent
CAPTURES_DIR = ROOT / "captures"
REPORTS_DIR = ROOT / "reports"
CAPTURES_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

st.set_page_config(
    page_title="Network Packet Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    :root { --navy:#0B1526; --panel:#111F33; --panel2:#172840; --cyan:#20C5E8; --muted:#9AAEC4; --line:#263B55; }
    .stApp { background: radial-gradient(ellipse at 12% 0%, #152941 0%, #0B1526 48%, #091321 100%); color:#EAF2FA; }
    [data-testid="stHeader"] { background:rgba(9,19,33,.82); }
    [data-testid="stSidebar"] { background:#0D192A; border-right:1px solid #20344D; }
    [data-testid="stSidebar"] * { color:#D9E7F4; }
    h1,h2,h3 { color:#F2F7FC !important; letter-spacing:-.02em; }
    p, label, .stMarkdown { color:#D4E1EF; }
    div[data-testid="stMetric"] { background:linear-gradient(135deg,#14263D,#102036); border:1px solid #2A415D; padding:15px 17px; border-radius:14px; box-shadow:0 8px 22px rgba(0,0,0,.13); }
    div[data-testid="stMetricLabel"] { color:#9FB3C9 !important; }
    div[data-testid="stMetricValue"] { color:#F5FAFF !important; }
    div[data-testid="stMetricDelta"] { color:#20C5E8 !important; }
    .hero { padding:20px 24px; border:1px solid #28415E; border-radius:18px; background:linear-gradient(110deg,rgba(25,52,79,.92),rgba(14,31,51,.96)); margin-bottom:18px; }
    .hero-kicker { color:#35D0EE; font-size:12px; text-transform:uppercase; letter-spacing:.16em; font-weight:700; }
    .hero-title { color:#F5FAFF; font-size:27px; font-weight:750; margin:6px 0; }
    .hero-sub { color:#AFC2D6; font-size:14px; }
    .panel { background:rgba(17,31,51,.86); border:1px solid #263D58; border-radius:15px; padding:16px 18px; }
    .status-good { color:#5BE0B2; font-weight:700; }
    .status-warn { color:#FFCA70; font-weight:700; }
    .small-muted { color:#98ACC2; font-size:12px; }
    div[data-testid="stDataFrame"] { border:1px solid #2A405A; border-radius:12px; overflow:hidden; }
    .stButton button, .stDownloadButton button { border-radius:9px; border:1px solid #2CAAC7; background:#0B8FB3; color:white; font-weight:650; }
    .stButton button:hover, .stDownloadButton button:hover { background:#087D9D; border-color:#4DD8F2; color:white; }
    div[data-baseweb="select"] > div, .stTextInput input, .stNumberInput input { background:#102139; border-color:#2B4562; color:#EAF2FA; }
    .stAlert { border-radius:12px; }
    hr { border-color:#263B55; }
    </style>
    """,
    unsafe_allow_html=True,
)


def initialize_state() -> None:
    defaults = {
        "packets": None,
        "alerts": None,
        "capture_info": None,
        "active_capture_path": "",
        "uploaded_capture_path": "",
        "analysis_future": None,
        "analysis_error": "",
        "analysis_notice": "",
        "capture_manager": None,
        "live_packet_estimate": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


initialize_state()
tshark_path = find_tshark()


@st.cache_resource
def get_analysis_executor():
    # Streamlit reruns the script after widget actions; cache the executor so
    # background tasks survive those reruns.
    return ThreadPoolExecutor(max_workers=2, thread_name_prefix="packet-analysis")


EXECUTOR = get_analysis_executor()


def current_thresholds() -> DetectionThresholds:
    defaults = load_default_thresholds()
    return DetectionThresholds(
        window_seconds=int(st.session_state.get("rule_window", defaults.window_seconds)),
        unique_destination_ports=int(st.session_state.get("rule_ports", defaults.unique_destination_ports)),
        dns_queries_per_source=int(st.session_state.get("rule_dns", defaults.dns_queries_per_source)),
        icmp_packets_per_source=int(st.session_state.get("rule_icmp", defaults.icmp_packets_per_source)),
        repeated_syn_attempts=int(st.session_state.get("rule_syn", defaults.repeated_syn_attempts)),
        source_bytes=int(st.session_state.get("rule_bytes", defaults.source_bytes)),
    )


def analyze_in_background(path: str, interface_label: str, capture_mode: str, threshold_config: DetectionThresholds, capture_details: dict | None = None):
    result = analyze_capture(path, tshark_path=tshark_path, capture_mode=capture_mode, interface=interface_label)
    if capture_details:
        result.capture_info.update(capture_details)
    alerts = detect_suspicious_activity(result.packets, threshold_config)
    return result.packets, alerts, result.capture_info


def consume_analysis_future() -> None:
    future = st.session_state.get("analysis_future")
    if future is not None and future.done():
        try:
            packets, alerts, capture_info = future.result()
            st.session_state.packets = packets
            st.session_state.alerts = alerts
            st.session_state.capture_info = capture_info
            st.session_state.analysis_error = ""
            st.session_state.analysis_notice = ""
        except Exception as exc:
            st.session_state.analysis_error = str(exc)
            st.session_state.analysis_notice = ""
        finally:
            st.session_state.analysis_future = None


def launch_analysis(path: str, interface_label: str = "", capture_mode: str = "Uploaded capture") -> None:
    if st.session_state.get("analysis_future") is not None and not st.session_state.analysis_future.done():
        st.warning("An analysis job is already running. Refresh its status before starting another.")
        return
    if not Path(path).is_file():
        st.error("The selected capture file no longer exists. Upload or capture it again.")
        return
    st.session_state.analysis_error = ""
    st.session_state.analysis_notice = "Analysis queued in the background. Open Packet Analysis to review progress and results."
    capture_details = None
    manager = st.session_state.get("capture_manager")
    if manager and manager.capture_start and str(manager.capture_start.file_path) == str(Path(path).resolve()):
        capture_details = {
            "capture_started_at": manager.capture_start.started_at.isoformat(timespec="seconds"),
            "capture_stopped_at": manager.stopped_at.isoformat(timespec="seconds") if manager.stopped_at else "In progress",
            "capture_duration_seconds": round(manager.elapsed_seconds(), 2),
        }
    st.session_state.analysis_future = EXECUTOR.submit(
        analyze_in_background, path, interface_label, capture_mode, current_thresholds(), capture_details
    )
    st.session_state.active_capture_path = path


def show_data_required() -> bool:
    packets = st.session_state.packets
    if packets is None:
        st.info("No analyzed capture is loaded yet. Upload a PCAP/PCAPNG file or capture traffic from the Live Capture page.")
        return False
    return True


def page_header(kicker: str, title: str, subtitle: str) -> None:
    st.markdown(
        f'<div class="hero"><div class="hero-kicker">{kicker}</div><div class="hero-title">{title}</div><div class="hero-sub">{subtitle}</div></div>',
        unsafe_allow_html=True,
    )


def render_dashboard() -> None:
    page_header("Overview", "Network activity at a glance", "Live capture or inspect a saved PCAP/PCAPNG file. Metrics are calculated from analyzed packet metadata.")
    packets = st.session_state.packets
    if packets is None:
        st.info("Start by uploading a capture or recording traffic from your network interface. No sample statistics are shown.")
        a, b = st.columns(2)
        with a:
            capture_engine = "TShark and Npcap" if IS_WINDOWS else "TShark and dumpcap/libpcap"
            st.markdown(f'<div class="panel"><b>Live capture</b><p class="small-muted">Use {capture_engine} to record traffic to a local PCAPNG file.</p></div>', unsafe_allow_html=True)
        with b:
            st.markdown('<div class="panel"><b>Offline analysis</b><p class="small-muted">Upload a PCAP/PCAPNG file and decode TCP, UDP, ICMP and DNS packets.</p></div>', unsafe_allow_html=True)
        return

    stats = protocol_statistics(packets)
    alerts = st.session_state.alerts if st.session_state.alerts is not None else pd.DataFrame()
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total packets", f"{stats['total']:,}")
    c2.metric("TCP", f"{stats['tcp']:,}")
    c3.metric("UDP", f"{stats['udp']:,}")
    c4.metric("ICMP", f"{stats['icmp']:,}")
    c5.metric("DNS", f"{stats['dns']:,}")
    c6.metric("Possible alerts", f"{len(alerts):,}")
    st.caption("DNS is counted separately as an application-layer protocol, so DNS packets also remain in their TCP or UDP totals.")

    left, right = st.columns([1.1, 1])
    with left:
        st.subheader("Protocol distribution")
        distribution = pd.DataFrame({
            "Protocol": ["TCP", "UDP", "ICMP", "Other"],
            "Packets": [stats["tcp"], stats["udp"], stats["icmp"], stats["other"]],
        }).set_index("Protocol")
        st.bar_chart(distribution, height=260)
    with right:
        st.subheader("Top source IP addresses")
        source_data = top_ip_addresses(packets, "src_ip", 7).set_index("ip_address")
        st.bar_chart(source_data, height=260) if not source_data.empty else st.caption("No source IP addresses were decoded.")
    left2, right2 = st.columns(2)
    with left2:
        st.subheader("Top destination IP addresses")
        destination_data = top_ip_addresses(packets, "dst_ip", 7).set_index("ip_address")
        st.bar_chart(destination_data, height=230) if not destination_data.empty else st.caption("No destination IP addresses were decoded.")
    with right2:
        st.subheader("Recent security alerts")
        if alerts.empty:
            st.success("No configured rule thresholds were exceeded in this capture.")
            st.caption("This is not proof that the network is free of threats.")
        else:
            st.dataframe(alerts.head(6), use_container_width=True, hide_index=True)
    info = st.session_state.capture_info or {}
    st.caption(f"Analyzed file: {info.get('file_name', 'Unknown')}  |  Mode: {info.get('capture_mode', 'Unknown')}  |  Observed duration: {info.get('duration_seconds', 0)} s")


def render_live_capture() -> None:
    page_header("Collection", "Live packet capture", "TShark captures to a local PCAPNG file. Stop the capture before running full packet analysis.")
    if not tshark_path:
        st.error("Wireshark/TShark was not found. Install Wireshark/TShark, then reopen this application.")
        if IS_WINDOWS:
            st.markdown("See the README section **Windows installation** for setup.")
        else:
            st.markdown("On Parrot OS / Debian, install TShark with `sudo apt update && sudo apt install -y tshark` and run `./setup_parrot.sh`.")
        return
    try:
        version = get_tshark_version(tshark_path)
        interfaces = list_interfaces(tshark_path)
    except Exception as exc:
        st.error(f"Capture environment check failed: {exc}")
        if IS_WINDOWS:
            st.info("On Windows, confirm Wireshark and Npcap are installed. Some adapters may require elevated permissions.")
        else:
            st.info(linux_capture_permission_hint() or "On Parrot OS / Linux, confirm tshark is installed and your user has dumpcap capture permissions.")
        return

    if st.session_state.capture_manager is None:
        st.session_state.capture_manager = CaptureManager(CAPTURES_DIR, tshark_path)
    manager: CaptureManager = st.session_state.capture_manager
    st.markdown(f'<div class="panel"><span class="status-good">● TShark detected</span><br/><span class="small-muted">{version}</span></div>', unsafe_allow_html=True)
    if not IS_WINDOWS and not has_active_wireshark_group():
        st.warning(linux_capture_permission_hint())
    interface_by_label = {item.label: item for item in interfaces}
    selected_label = st.selectbox("Network interface", list(interface_by_label.keys()), help="Choose the adapter that carries the traffic you want to inspect. TShark interface names come from Wireshark.")
    capture_filter = st.text_input("Optional capture filter (BPF)", placeholder="Example: port 53", help="Leave blank to capture all packets visible to this adapter. Filters limit what is recorded; they do not generate traffic.")

    running = manager.is_running
    status_col, duration_col, file_col = st.columns(3)
    with status_col:
        st.metric("Capture status", "RUNNING" if running else "STOPPED")
    with duration_col:
        st.metric("Duration", f"{manager.elapsed_seconds():.1f} s" if manager.capture_start else "—")
    with file_col:
        current_file = manager.capture_start.file_path.name if manager.capture_start else "—"
        st.metric("Capture file", current_file)

    start_col, stop_col, refresh_col = st.columns(3)
    with start_col:
        if st.button("▶ Start capture", disabled=running, use_container_width=True):
            try:
                started = manager.start(interface_by_label[selected_label], capture_filter)
                st.session_state.active_capture_path = str(started.file_path)
                st.session_state.live_packet_estimate = None
                st.success(f"Capture started: {started.file_path.name}")
                st.rerun()
            except Exception as exc:
                st.error(str(exc))
    with stop_col:
        if st.button("■ Stop capture", disabled=not running, use_container_width=True):
            path = manager.stop()
            if path and path.exists():
                st.session_state.active_capture_path = str(path)
                st.success(f"Capture saved: {path.name}")
            if manager.last_error:
                st.warning(manager.last_error)
            st.rerun()
    with refresh_col:
        if st.button("Refresh live count estimate", disabled=not running, use_container_width=True):
            count = manager.refresh_live_packet_count()
            st.session_state.live_packet_estimate = count
            st.rerun()

    if manager.is_running:
        estimate = st.session_state.live_packet_estimate
        st.info(f"Capture is active. Best-effort packet estimate: {estimate:,}" if estimate is not None else "Capture is active. Live packet count is not currently readable; stop the capture for a complete packet count.")
        st.caption("The count is refreshed manually to avoid repeatedly opening a capture file while TShark is writing it.")
    elif manager.capture_start:
        saved_path = manager.capture_start.file_path
        st.success(f"Saved locally at: {saved_path}")
        if saved_path.exists() and saved_path.stat().st_size > 0:
            st.download_button("Download captured PCAPNG", data=saved_path.read_bytes(), file_name=saved_path.name, mime="application/octet-stream", key="download_live_capture")
            if st.button("Analyze this capture", type="primary"):
                launch_analysis(str(saved_path), manager.capture_start.interface_label, "Live capture")
                st.rerun()
        else:
            st.warning("The capture file is empty. Generate some normal network activity and capture again.")
    if manager.last_error and not manager.is_running:
        st.warning(manager.last_error)
    if st.session_state.analysis_notice:
        st.info(st.session_state.analysis_notice)
    if st.session_state.analysis_error:
        st.error(st.session_state.analysis_error)
    st.caption("Captures stay on this computer. Only packet metadata is shown in the application; payload bytes are not intentionally displayed or exported.")


def render_packet_analysis() -> None:
    page_header("Inspection", "Packet analysis", "Upload a PCAP/PCAPNG file or analyze a completed local capture. Decoding runs in a background worker.")
    uploaded = st.file_uploader("Upload a packet capture", type=["pcap", "pcapng", "cap"], help="Choose a locally saved Wireshark capture. Files remain on this computer.")
    if uploaded is not None:
        upload_bytes = uploaded.getvalue()
        digest = hashlib.sha256(upload_bytes).hexdigest()[:16]
        upload_key = f"{uploaded.name}:{uploaded.size}:{digest}"
        if st.session_state.get("last_upload_key") != upload_key:
            safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", Path(uploaded.name).name)
            destination = CAPTURES_DIR / f"upload_{uuid.uuid4().hex[:8]}_{safe_name}"
            destination.write_bytes(upload_bytes)
            st.session_state.uploaded_capture_path = str(destination)
            st.session_state.last_upload_key = upload_key
        st.caption(f"Uploaded and saved locally: {Path(st.session_state.uploaded_capture_path).name}")

    capture_files = sorted(
        [p for p in CAPTURES_DIR.glob("*") if p.is_file() and p.suffix.lower() in {".pcap", ".pcapng", ".cap"}],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    options = [str(p) for p in capture_files]
    if options:
        names = {str(p): f"{p.name} ({p.stat().st_size:,} bytes)" for p in capture_files}
        default_path = st.session_state.uploaded_capture_path if st.session_state.uploaded_capture_path in options else (st.session_state.active_capture_path if st.session_state.active_capture_path in options else options[0])
        selected_path = st.selectbox("Capture file to analyze", options, index=options.index(default_path), format_func=lambda value: names.get(value, Path(value).name))
        if st.button("Analyze selected capture", type="primary", disabled=st.session_state.analysis_future is not None):
            mode = "Live capture" if Path(selected_path).name.startswith("capture_") else "Uploaded capture"
            interface = ""
            manager = st.session_state.capture_manager
            if manager and manager.capture_start and str(manager.capture_start.file_path) == selected_path:
                interface = manager.capture_start.interface_label
            launch_analysis(selected_path, interface, mode)
            st.rerun()
    else:
        st.info("No PCAP/PCAPNG files are available in the captures folder yet.")

    consume_analysis_future()
    future = st.session_state.analysis_future
    if future is not None:
        st.warning("Analysis is running in the background. Select Refresh analysis status when you want to check for completion.")
        if st.button("Refresh analysis status", key="refresh_analysis"):
            consume_analysis_future()
            st.rerun()
    if st.session_state.analysis_error:
        st.error(st.session_state.analysis_error)
    if st.session_state.packets is not None:
        packets = st.session_state.packets
        st.success(f"Analysis ready: {len(packets):,} packets decoded.")
        proto = st.selectbox("Protocol view", ["All", "TCP", "UDP", "ICMP", "DNS"], key="packet_protocol_filter")
        query = st.text_input("Search packet metadata", placeholder="Search IP address, port, DNS name, flags, or info…", key="packet_search")
        view = packets
        if proto == "DNS":
            view = view[view["is_dns"].fillna(False)]
        elif proto == "ICMP":
            view = view[view["base_protocol"].astype(str).str.upper().isin(["ICMP", "ICMPV6"])]
        elif proto in {"TCP", "UDP"}:
            view = view[view["base_protocol"].astype(str).str.upper() == proto]
        if query.strip():
            q = query.strip()
            mask = pd.Series(False, index=view.index)
            for col in view.columns:
                mask |= view[col].astype(str).str.contains(q, case=False, na=False, regex=False)
            view = view[mask]
        st.caption(f"Showing {len(view):,} of {len(packets):,} analyzed packets. Payload data is not displayed.")
        display_cols = ["frame_number", "timestamp", "base_protocol", "src_ip", "src_port", "dst_ip", "dst_port", "length", "tcp_flags", "icmp_type", "icmp_code", "is_dns", "dns_query_name", "dns_query_type", "dns_is_response", "dns_response_info"]
        st.dataframe(view[display_cols], use_container_width=True, hide_index=True, height=440)
        st.download_button("Export filtered packet table (CSV)", data=packets_csv_bytes(view), file_name="packet_analysis.csv", mime="text/csv")


def render_threat_detection() -> None:
    page_header("Detection", "Possible suspicious activity", "Passive heuristics inspect observed metadata only. An alert is an indicator for review, not proof of an attack.")
    st.subheader("Detection thresholds")
    defaults = load_default_thresholds()
    c1, c2, c3 = st.columns(3)
    with c1:
        st.number_input("Time window (seconds)", min_value=10, max_value=600, step=10, value=int(st.session_state.get("rule_window", defaults.window_seconds)), key="rule_window")
        st.number_input("Unique destination ports", min_value=3, max_value=500, step=1, value=int(st.session_state.get("rule_ports", defaults.unique_destination_ports)), key="rule_ports")
    with c2:
        st.number_input("DNS queries per source", min_value=5, max_value=5000, step=5, value=int(st.session_state.get("rule_dns", defaults.dns_queries_per_source)), key="rule_dns")
        st.number_input("ICMP packets per source", min_value=5, max_value=5000, step=5, value=int(st.session_state.get("rule_icmp", defaults.icmp_packets_per_source)), key="rule_icmp")
    with c3:
        st.number_input("Repeated SYN attempts", min_value=3, max_value=1000, step=1, value=int(st.session_state.get("rule_syn", defaults.repeated_syn_attempts)), key="rule_syn")
        st.number_input("Source volume threshold (MiB)", min_value=1, max_value=5000, step=1, value=max(1, math.ceil(int(st.session_state.get("rule_bytes", defaults.source_bytes)) / (1024 * 1024))), key="rule_bytes_mib")
        st.session_state.rule_bytes = int(st.session_state.rule_bytes_mib) * 1024 * 1024
    if st.button("Re-run detection with these thresholds", disabled=st.session_state.packets is None):
        st.session_state.alerts = detect_suspicious_activity(st.session_state.packets, current_thresholds())
        st.success("Detection rules re-evaluated against the loaded packet data.")
    if not show_data_required():
        return
    alerts = st.session_state.alerts if st.session_state.alerts is not None else pd.DataFrame()
    if alerts.empty:
        st.success("No current rule threshold was exceeded in this analyzed capture.")
        st.caption("Thresholds are heuristic and should be adjusted for the size and normal behavior of the monitored network.")
    else:
        high = int((alerts["severity"] == "High").sum())
        medium = int((alerts["severity"] == "Medium").sum())
        low = int((alerts["severity"] == "Low").sum())
        x1, x2, x3, x4 = st.columns(4)
        x1.metric("Total alerts", len(alerts))
        x2.metric("High", high)
        x3.metric("Medium", medium)
        x4.metric("Low", low)
        st.dataframe(alerts, use_container_width=True, hide_index=True, height=430)
        st.download_button("Download security alerts (CSV)", alerts_csv_bytes(alerts), file_name="security_alerts.csv", mime="text/csv")
    with st.expander("Detection rule explanations"):
        st.markdown("""
        - **Port-scan pattern:** distinct TCP/UDP destination ports from a source in one time window.
        - **High DNS query volume:** DNS query packets per source and time window; response packets are excluded.
        - **High ICMP volume:** ICMP/ICMPv6 packet count per source and time window.
        - **Repeated TCP connection attempts:** SYN set without ACK to the same destination and port.
        - **High source traffic volume:** sum of observed frame lengths per source and time window.

        These rules do not scan, inject, spoof, or block traffic. Legitimate software updates, monitoring, backups, DNS retries, and diagnostics can trigger indicators.
        """)


def render_reports() -> None:
    page_header("Reporting", "Network activity reports", "Download a PDF summary and CSV exports generated from the currently analyzed capture.")
    if not show_data_required():
        return
    packets = st.session_state.packets
    alerts = st.session_state.alerts if st.session_state.alerts is not None else pd.DataFrame()
    info = st.session_state.capture_info or {}
    stats = protocol_statistics(packets)
    st.markdown(f"**Capture:** `{info.get('file_name', 'Unknown')}`  |  **Packets:** {stats['total']:,}  |  **Possible alerts:** {len(alerts):,}")
    col1, col2, col3 = st.columns(3)
    with col1:
        st.download_button("Download PDF report", data=generate_pdf_report(packets, alerts, info), file_name=f"network_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf", mime="application/pdf", use_container_width=True)
    with col2:
        st.download_button("Export all packets (CSV)", data=packets_csv_bytes(packets), file_name="all_packets.csv", mime="text/csv", use_container_width=True)
    with col3:
        st.download_button("Export alerts (CSV)", data=alerts_csv_bytes(alerts), file_name="security_alerts.csv", mime="text/csv", use_container_width=True)
    st.subheader("Report preview")
    st.dataframe(pd.DataFrame([
        {"Metric": "Total packets", "Value": stats["total"]},
        {"Metric": "TCP packets", "Value": stats["tcp"]},
        {"Metric": "UDP packets", "Value": stats["udp"]},
        {"Metric": "ICMP packets", "Value": stats["icmp"]},
        {"Metric": "DNS packets (overlapping)", "Value": stats["dns"]},
        {"Metric": "Possible alerts", "Value": len(alerts)},
    ]), use_container_width=True, hide_index=True)


def render_project_guide() -> None:
    page_header("Reference", "Project guide", "A quick walkthrough for the Group 2 System Security Lab demonstration.")
    st.markdown("""
    ### Demonstration sequence
    1. Open **Live Capture**, confirm TShark is detected, and choose the active Wi-Fi/Ethernet adapter.
    2. Start capture, generate ordinary traffic by opening a few websites or running normal applications, then stop capture.
    3. Analyze the saved PCAPNG file. Alternatively, upload a PCAP/PCAPNG from Wireshark.
    4. Visit **Packet Analysis** and filter TCP, UDP, ICMP and DNS separately.
    5. Open **Possible Suspicious Activity**, explain the five passive rules and their evidence.
    6. Open **Reports** and download the PDF, packet CSV and alert CSV.

    ### Parrot OS / Linux prerequisites
    - Python 3.11+ with `python3-venv` and project `.venv` (via `./setup_parrot.sh`).
    - `tshark` and `wireshark-common` installed (`sudo apt install -y tshark`).
    - Non-root capture rights via the `wireshark` group (`sudo dpkg-reconfigure wireshark-common` -> Yes, then `sudo usermod -aG wireshark $USER` and re-login).

    ### Windows prerequisites
    - Python 3.11 or 3.12 (64-bit recommended).
    - Wireshark installed with TShark and Npcap enabled.
    - Capture permission for the selected interface. When a permission error occurs, repair Npcap and retry with appropriate permissions.

    ### Important interpretation note
    The project is a metadata-based educational monitor. It does not decrypt TLS, inspect application payloads, prove malicious intent, block traffic, or replace an enterprise IDS/SIEM. DNS is shown as an overlapping application-layer metric.
    """)


# Sidebar
with st.sidebar:
    st.markdown("## 🛡️ NetScope")
    st.caption("NETWORK PACKET MONITOR")
    page = st.radio("Navigation", ["Dashboard", "Live Capture", "Packet Analysis", "Threat Detection", "Reports", "Project Guide"], label_visibility="collapsed")
    st.divider()
    if tshark_path:
        st.markdown('<span class="status-good">● TShark available</span>', unsafe_allow_html=True)
    else:
        st.markdown('<span class="status-warn">● TShark not found</span>', unsafe_allow_html=True)
    st.caption("LOCAL PROCESSING ONLY")
    st.caption("No cloud upload or remote analysis.")

consume_analysis_future()
if page == "Dashboard":
    render_dashboard()
elif page == "Live Capture":
    render_live_capture()
elif page == "Packet Analysis":
    render_packet_analysis()
elif page == "Threat Detection":
    render_threat_detection()
elif page == "Reports":
    render_reports()
else:
    render_project_guide()

st.markdown("<hr/><div class='small-muted'>Network Packet Monitoring and Analysis System · Group 2 · System Security Lab</div>", unsafe_allow_html=True)
