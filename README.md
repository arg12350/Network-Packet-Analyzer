# Network Packet Monitoring and Analysis System

**Group 2 | System Security Lab | Python + Wireshark/TShark + PyShark + Streamlit**

A local, GUI-based defensive monitoring mini-project. It records network traffic with Wireshark's TShark engine, saves captures as PCAPNG, decodes packets with PyShark, displays TCP/UDP/ICMP/DNS metadata, applies passive threshold-based indicators, and exports PDF/CSV reports.

> **Important:** This is an educational metadata-based monitor. An alert is a possible indicator, not proof of an attack. The program does not inject packets, spoof addresses, scan targets, block traffic, decrypt TLS, or intentionally expose packet payloads. Use it only on networks and devices you are authorized to monitor.

## 1. Features

- **Live capture:** lists TShark capture interfaces (`tshark -D`), starts/stops a local TShark capture, and saves PCAPNG files in `captures/`.
- **Offline capture analysis:** upload `.pcap`, `.pcapng`, or `.cap` files from the Streamlit interface.
- **Protocol analysis:** TCP ports/flags, UDP ports, ICMP type/code, and DNS query name/type/response metadata; source/destination IP and packet timestamp/length.
- **Passive possible-activity rules:** destination-port fan-out, DNS query rate, ICMP rate, repeated TCP SYN attempts, and source byte volume.
- **Reports:** downloadable PDF, all-packet CSV, filtered-packet CSV, and alert CSV.
- **Local-only operation:** no packet uploads, cloud APIs, or remote telemetry are used by the application.

DNS is an application-layer protocol. Its count is intentionally shown separately and may overlap with TCP or UDP packet totals. The protocol distribution chart uses mutually exclusive base-protocol classes (TCP, UDP, ICMP, Other).

## 2. Project structure

```text
Network-Packet-Monitor/
├── app.py                       # Streamlit GUI and integration
├── analyzer.py                  # PyShark decoding and packet normalization
├── packet_capture.py            # TShark discovery, interface list and capture lifecycle
├── threat_detection.py          # Passive rule-based detection
├── report_generator.py          # PDF and CSV exports
├── requirements.txt
├── setup_parrot.sh              # Parrot OS / Debian dependency & permission setup
├── start_parrot.sh              # One-command setup & launcher for Parrot OS / Linux
├── run_app.sh                   # Quick launcher for Parrot OS / Linux
├── Start_Project.bat            # One-click setup (first run) and dashboard launcher
├── run_app.bat                  # Alternative launcher after setup
├── setup_windows.bat            # Alternative setup helper
├── config/default_rules.json    # Default detection thresholds
├── captures/                    # Local PCAP/PCAPNG files and capture logs
├── reports/                     # Optional location for saved reports
├── assets/                      # Optional local visual assets
├── docs/                        # Project report, testing, screenshot and viva guides
├── tests/                       # Unit tests for statistics and detection rules
└── .streamlit/config.toml        # Dashboard theme
```

## 3. Parrot OS / Linux installation (recommended on Parrot OS)

Parrot OS uses Debian's `tshark` / `dumpcap` capture engine and PEP 668 externally managed Python environments, so dependencies are isolated inside `.venv/`.

### Quick setup & launch

```bash
chmod +x setup_parrot.sh start_parrot.sh run_app.sh
./setup_parrot.sh
./start_parrot.sh
```

`setup_parrot.sh` checks/installs `tshark`, `wireshark-common`, `libcap2-bin`, `python3-venv`, and `python3-pip` via `apt`, configures non-root packet capture (adds your user to the `wireshark` group and enables `dumpcap` privileges via `dpkg-reconfigure wireshark-common`), creates `.venv/`, and installs `requirements.txt`.

> **Important after first-time group setup:** If `setup_parrot.sh` adds your user to the `wireshark` group, log out and log back in (or run `newgrp wireshark` in the terminal) before running `./start_parrot.sh` so live capture works without `sudo`.

After setup, start the dashboard anytime with `./run_app.sh` (or `./start_parrot.sh`), then open `http://127.0.0.1:8501` in your browser.

## 4. Windows installation (easy method)

You do **not** need VS Code to use the application. VS Code is optional and is only needed if you want to inspect or edit the source code.

### One-time prerequisites

1. Install **Python 3.12 (64-bit)** from [python.org](https://www.python.org/downloads/). Python 3.11 is also suitable. During setup, enable **Add python.exe to PATH**.
2. Install **Wireshark** from [wireshark.org](https://www.wireshark.org/download.html). Keep TShark selected in the installer (normally selected by default).
3. Install **Npcap** from [npcap.com](https://npcap.com/#download). It provides the Windows packet-capture driver. Restart Windows if the installer requests it.

These prerequisites are required for the real packet capture/decoding engine. Capturing on some Windows installations may also require running with suitable permissions, depending on the Npcap access option chosen during installation.

### Every time you want to launch the project

1. Extract `Network-Packet-Monitor.zip` to a normal folder. Do not run it from inside the ZIP preview.
2. Open the extracted folder in File Explorer.
3. Double-click **`Start_Project.bat`**.
4. On the first run, it automatically creates the private `.venv` environment and installs the Python packages. This step needs an internet connection.
5. The dashboard then starts and Streamlit opens it in your browser, usually at `http://localhost:8501`.

Keep the black launcher window open while using the dashboard. Close that window when you finish to stop the local app. Later launches skip the dependency installation and start the dashboard directly.

### Optional: open the source code in VS Code

If you want to inspect or edit the project, open VS Code, select **File -> Open Folder**, and choose the extracted `Network-Packet-Monitor` folder. This is optional; the normal dashboard workflow does not require VS Code or manual terminal commands.

### Alternative manual setup

The original `setup_windows.bat` and `run_app.bat` are still included. You can use them instead of `Start_Project.bat` if you prefer a separate setup and launch step. TShark's interface list is used by the GUI; if no interfaces appear, check Npcap installation, adapter state and capture permissions. See [TShark's manual](https://www.wireshark.org/docs/man-pages/tshark.html) for its `-D`, `-i`, and `-w` options.

## 5. How to use the GUI

### Live capture

1. Select **Live Capture** in the left navigation.
2. Confirm that TShark is detected and select the active Wi-Fi/Ethernet adapter.
3. Leave the optional BPF capture filter blank for a general capture, or enter a filter such as `port 53` to record DNS-related traffic only.
4. Select **Start capture**. Generate ordinary activity on your own computer (for example, open a few websites).
5. Select **Stop capture**. The PCAPNG file is saved under `captures/`.
6. Select **Analyze this capture** or open **Packet Analysis** and choose the saved file.

The live packet count is best-effort because a capture file is still being written. If Windows/TShark does not permit a concurrent reader, the count is shown as unavailable; the complete count is calculated after capture analysis.

### Upload and analyze an existing capture

1. Open **Packet Analysis**.
2. Choose a `.pcap`, `.pcapng`, or `.cap` file.
3. Select **Analyze selected capture**.
4. Analysis runs in a background worker. Press **Refresh analysis status** to check completion.
5. Use the protocol selector and search box to inspect records.

### Threat detection

Open **Threat Detection** to adjust the time window and five rule thresholds. Select **Re-run detection** to apply them to the loaded packet data. Every alert contains the source, destination (where applicable), timestamp, severity, reason and evidence derived from the capture.

### Reports

Open **Reports** and download the PDF, all-packet CSV and alert CSV. A filtered packet CSV is also available from Packet Analysis.

## 6. Detection rules and interpretation

| Rule | Default threshold | What is measured |
|---|---:|---|
| Port-scan pattern | 15 distinct destination ports | Per source + destination + 60-second bucket |
| High DNS query volume | 100 DNS queries | Per source + 60-second bucket; responses excluded |
| High ICMP volume | 50 packets | Per source + 60-second bucket |
| Repeated TCP connection attempts | 10 SYN-without-ACK packets | Per source + destination + destination port + bucket |
| High source traffic volume | 10,000,000 bytes | Sum of frame lengths per source + bucket |

Thresholds are editable in the GUI and default values are stored in `config/default_rules.json`. These rules are deliberately simple and can trigger on legitimate activity such as software updates, DNS retries, backups, diagnostics or monitoring. They are not a replacement for a tuned IDS/SIEM.

## 7. Troubleshooting

**TShark not found**

- **Parrot OS / Linux:** Install TShark with `sudo apt update && sudo apt install -y tshark` and confirm `which tshark`.
- **Windows:** Repair/reinstall Wireshark and ensure TShark is installed. The app searches `PATH` and `C:\Program Files\Wireshark\tshark.exe`.

**No interfaces listed / Permission denied (`dumpcap` or Npcap)**

- **Parrot OS / Linux:** Non-root capture requires `dumpcap` capture rights and membership in the `wireshark` group:
  ```bash
  sudo dpkg-reconfigure wireshark-common   # select <Yes>
  sudo usermod -aG wireshark "$USER"
  newgrp wireshark   # or log out and back in
  ```
  Verify with `tshark -D` and `getcap /usr/bin/dumpcap` (should show `cap_net_admin,cap_net_raw=eip`).
- **Windows:** Install or repair Npcap, restart Windows if required, and confirm the network adapter is enabled.

**Access denied / capture immediately exits**

- Review the log in `captures/` corresponding to the capture timestamp.
- Close other capture sessions, repair Npcap, and retry with the appropriate permissions.
- Avoid running the application on networks where you do not have authorization.

**PCAP/PCAPNG upload fails**

- Confirm the file opens in Wireshark.
- Make sure the file is complete and non-empty (copy it locally if it is on a removable/network drive).
- Very large files need more memory and time. The UI analyzes asynchronously, but PyShark/TShark must still decode the complete file.

**No alerts are generated**

- That is a valid result: no configured threshold was crossed in this capture. Use a longer capture of ordinary traffic or lower a threshold modestly for a controlled demonstration. Do not manufacture attack traffic.

**Browser page does not open**

- Keep the terminal running and open the local URL printed by Streamlit.
- Check that port 8501 is not already occupied; Streamlit may suggest another local port.

## 8. Tests and verification

Run the project's unit tests:

```bash
# Parrot OS / Linux
.venv/bin/python -m pytest -q

# Windows
python -m pytest -q
```

Run a syntax check:

```bash
# Parrot OS / Linux
.venv/bin/python -m compileall -q .

# Windows
python -m compileall -q .
```

These automated checks cover the local statistics, capture wrapper, and rule logic. Live packet capture depends on the host OS (`tshark`/`dumpcap` permissions on Parrot OS or Npcap/adapter drivers on Windows). Complete the manual checklist in `docs/TESTING.md` on the target host before presenting the project.

## 9. Documentation

- `docs/PROJECT_REPORT.md` - abstract through conclusion and future scope, including architecture.
- `docs/SCREENSHOT_GUIDE.md` - recommended screenshots for the college report/demo.
- `docs/TESTING.md` - automated and manual test checklist with honest environment limitations.
- `docs/VERIFICATION_STATUS.md` - checks completed in the build environment and host-only checks still pending.
- `docs/VIVA_QUESTIONS.md` - viva questions and short answers.

## 10. Responsible use

Capture only traffic on your own computer or a network for which you have explicit authorization. A packet capture can contain private metadata (IP addresses, DNS names, device identifiers and timing information). Protect capture files, avoid sharing them publicly, and delete them when no longer needed.
