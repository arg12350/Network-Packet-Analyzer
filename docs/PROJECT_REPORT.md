# Network Packet Monitoring and Analysis System

**Group 2 - System Security Lab**

## 1. Abstract

The Network Packet Monitoring and Analysis System is a local, GUI-based defensive monitoring application developed using Python, Wireshark/TShark, PyShark, Streamlit, Pandas and ReportLab. It captures packets from a selected network interface or accepts an existing PCAP/PCAPNG file. The captured traffic is decoded and normalized into packet metadata such as timestamps, source and destination IP addresses, ports, TCP flags, ICMP type/code and DNS query/response details. The application applies configurable passive rules to highlight patterns that may deserve investigation, including high destination-port fan-out, excessive DNS queries, high ICMP volume, repeated TCP SYN attempts and unusually high traffic volume from one source. It presents protocol statistics, IP rankings and alert evidence in an interactive dashboard, and generates downloadable PDF and CSV reports. All processing is performed locally. Alerts are heuristic indicators and are not treated as proof of malicious behavior.

## 2. Introduction

Computer networks carry many types of communication, including web traffic, name resolution, connection establishment and diagnostic messages. Packet analysis helps administrators understand this activity and investigate unusual behavior. Wireshark is a widely used network protocol analyzer. Its command-line companion, TShark, can capture packets and write them to standard capture files. PyShark provides a Python interface to TShark's protocol decoding, while Streamlit can present the resulting analysis through a local browser interface.

This project combines these components into one application so a student can capture or upload a packet trace, inspect protocol metadata, review possible suspicious patterns and prepare a report without manually operating Wireshark for every analysis step.

## 3. Problem statement

Manual packet inspection can be time-consuming for beginners. A user may need to move between a capture utility, spreadsheets and a document editor to understand protocol activity and prepare findings. The project addresses this by providing a unified local interface for packet acquisition, protocol analysis, passive indicators and reporting.

## 4. Objectives

1. Capture packets from an available network interface using Wireshark's TShark engine.
2. Read and decode PCAP/PCAPNG captures using PyShark.
3. Analyze TCP, UDP, ICMP/ICMPv6 and DNS metadata.
4. Display actual packet counts, protocol distribution and top source/destination IP addresses.
5. Identify possible suspicious activity using configurable, evidence-backed passive rules.
6. Export packet records and alerts as CSV and generate a PDF network activity report.
7. Keep packet processing local and avoid intentionally collecting or displaying application payload content.

## 5. Hardware and software requirements

### Hardware

- Windows 10/11 computer (64-bit recommended).
- At least 4 GB RAM; 8 GB or more recommended for larger capture files.
- Network adapter (Wi-Fi or Ethernet) supported by Npcap.
- Sufficient free disk space for local PCAP/PCAPNG captures and reports.

### Software

- Python 3.11 or 3.12.
- Wireshark with TShark installed.
- Npcap on Windows for live packet capture.
- Python packages: Streamlit, PyShark, Pandas, ReportLab and Pytest.
- VS Code (recommended editor) and a modern web browser.

## 6. System architecture

```mermaid
flowchart TD
    A[Network Interface] --> B[TShark / Wireshark Capture Engine]
    B --> C[Local PCAPNG File]
    U[Existing PCAP / PCAPNG Upload] --> C
    C --> D[PyShark Decoder]
    D --> E[Packet Metadata DataFrame]
    E --> F[Protocol Statistics and IP Rankings]
    E --> G[Passive Rule-Based Detection]
    F --> H[Streamlit Dashboard]
    G --> H
    E --> I[CSV Export]
    G --> I
    F --> J[ReportLab PDF Generator]
    G --> J
    H --> J
```

### Architecture explanation

- **Acquisition layer:** TShark reads an authorized network interface and writes a PCAPNG file. The upload option can instead supply a capture produced by Wireshark or another compatible tool.
- **Decoding layer:** PyShark opens the capture and uses the installed TShark dissectors to decode protocol fields.
- **Analysis layer:** Pandas stores normalized metadata, calculates counts and aggregates IP addresses. DNS is counted as an application-layer protocol separately from the underlying TCP/UDP base protocol.
- **Detection layer:** rule-based checks group observed packet metadata into time windows and generate alerts only when configured thresholds are reached.
- **Presentation/reporting layer:** Streamlit displays dashboard pages and downloads; ReportLab builds the PDF document and Pandas provides CSV exports.

## 7. Module descriptions

| Module | Responsibility |
|---|---|
| `app.py` | Streamlit navigation, upload, capture controls, dashboard, filters, detection settings and download buttons. Analysis is submitted to a background worker so the page can remain responsive. |
| `packet_capture.py` | Finds TShark, checks its version, lists capture interfaces, manages the TShark process, stores PCAPNG files and reads capture logs. |
| `analyzer.py` | Opens PCAP/PCAPNG with PyShark, extracts packet metadata, creates a Pandas DataFrame and calculates protocol/IP statistics. |
| `threat_detection.py` | Applies passive port-fan-out, DNS-rate, ICMP-rate, repeated-SYN and source-volume rules. |
| `report_generator.py` | Exports packet/alert CSV files and composes a PDF summary from current analysis data. |
| `config/default_rules.json` | Provides default thresholds that can also be changed through the GUI. |

## 8. Working methodology

1. Start the local Streamlit application.
2. For live collection, the application invokes `tshark -D` to list available capture interfaces.
3. The user selects an authorized interface and optionally enters a BPF capture filter.
4. TShark starts capture and writes packets to a timestamped `.pcapng` file in the `captures` folder.
5. The user stops the capture. Alternatively, the user uploads an existing capture file.
6. PyShark reads the selected file and decodes each packet. The application retains selected metadata only; raw payload bytes are not exported into the table.
7. Pandas builds the packet table and computes total/TCP/UDP/ICMP/DNS counts, protocol distribution and top IP addresses.
8. The detection module groups observations into time windows and evaluates the configured rules.
9. The GUI presents packet filters and alert evidence. The user can export CSV files and a PDF report.

## 9. Suspicious traffic detection methodology

The system implements the following five passive indicators. Thresholds are configurable from the Threat Detection page.

| Indicator | Observation | Default threshold |
|---|---|---:|
| Port-scan pattern | Number of distinct TCP/UDP destination ports reached by one source at one destination inside a time bucket | 15 in 60 seconds |
| High DNS query volume | DNS query packets from one source; responses are excluded | 100 in 60 seconds |
| High ICMP volume | ICMP/ICMPv6 packets from one source | 50 in 60 seconds |
| Repeated TCP connection attempts | TCP SYN set without ACK to the same destination and port | 10 in 60 seconds |
| High source traffic volume | Sum of packet frame lengths for one source | 10,000,000 bytes in 60 seconds |

Severity is assigned relative to the configured threshold. The alert includes the source, destination where applicable, timestamp, explanation and supporting packet counts or field samples. The rules are intentionally conservative and are not a substitute for a full intrusion-detection system. Legitimate updates, backups, retries, health checks and diagnostics can produce similar patterns.

## 10. Testing approach

Automated tests validate protocol statistic calculations, DNS overlap behavior and alert generation from controlled DataFrame fixtures. Syntax validation checks Python modules. Manual testing on the target Windows computer is required for the environment-dependent functions: TShark detection, interface enumeration, Npcap/permission handling, live capture, PCAP/PCAPNG decoding, browser interaction and PDF download. See `TESTING.md` for the checklist and verification status. Do not claim live capture passed until it has been demonstrated on the actual Windows host.

## 11. Advantages

- Single browser-based GUI for capture, analysis, detection and reports.
- Uses the same TShark dissectors as Wireshark for packet decoding.
- Supports both live traffic collection and offline PCAP/PCAPNG analysis.
- Presents protocol-specific packet metadata with searchable tables.
- Uses configurable rules and displays evidence for every generated alert.
- Creates PDF and CSV outputs from the analyzed file rather than hardcoded sample values.
- Keeps processing on the local computer and avoids intentionally collecting packet payloads.

## 12. Limitations

- Live capture depends on Wireshark/TShark, Npcap, adapter compatibility and Windows permissions.
- Some network adapters, VPNs, virtual interfaces or Wi-Fi drivers may expose limited traffic.
- Packet visibility is limited by the selected interface, capture filter, network topology and endpoint encryption.
- TLS/HTTPS application data is generally encrypted and is not decrypted by this project.
- The rules are threshold-based and can generate false positives or miss activity below thresholds.
- Very large capture files consume memory and require more decoding time.
- A local host capture does not necessarily show all traffic exchanged by every device on a switched network.

## 13. Conclusion

The Network Packet Monitoring and Analysis System provides an integrated educational workflow for capturing packet traces, analyzing TCP/UDP/ICMP/DNS metadata, identifying possible suspicious activity and generating network activity reports. By connecting TShark, PyShark, Pandas, Streamlit and ReportLab, the project demonstrates how network protocol analysis and defensive monitoring can be organized into a practical local application. The result is intended for learning and authorized monitoring, with alerts interpreted as evidence-backed indicators rather than definitive attack classifications.

## 14. Future scope

- Add scheduled rotation and retention policies for long-running captures.
- Add configurable alert suppression and allow-list rules for known services.
- Add additional protocol metadata (HTTP metadata where visible, DHCP, ARP, TLS handshake metadata).
- Add time-series views for packet rate, protocol rate and source byte rate.
- Add signed report metadata and capture integrity hashes.
- Add optional local database storage for multiple capture sessions and comparison.
- Evaluate rule quality against labeled, authorized training datasets and document precision/recall.

## 15. References

- Wireshark Project, TShark Manual: https://www.wireshark.org/docs/man-pages/tshark.html
- Wireshark User's Guide: https://www.wireshark.org/docs/wsug_html/
- PyShark project documentation/source: https://github.com/KimiNewt/pyshark
- Streamlit documentation: https://docs.streamlit.io/
- Npcap project: https://npcap.com/
- ReportLab documentation: https://docs.reportlab.com/
