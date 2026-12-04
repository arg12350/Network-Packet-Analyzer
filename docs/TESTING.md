# Testing and Verification Checklist

This checklist separates tests that can be run without a specific network adapter from tests that must be performed on the target Windows computer.

## Automated checks

Run in the project environment:

```bat
python -m compileall -q .
python -m pytest -q
```

The unit tests use controlled in-memory packet-metadata rows to verify the aggregation and alert rules. These rows are test fixtures only; they are not presented by the application as captured traffic and are not included in its dashboard by default.

## Manual Windows acceptance tests

| ID | Test | Procedure | Expected result | Status on a new PC |
|---|---|---|---|---|
| W-01 | App launch | Run `run_app.bat` or `python -m streamlit run app.py` | Local browser dashboard opens | Pending host verification |
| W-02 | TShark discovery | Open Live Capture | Version detected or a readable installation message appears | Pending host verification |
| W-03 | Interface enumeration | Open interface selector | Available capture adapters are listed | Pending Npcap/adapter verification |
| W-04 | Live capture | Start, generate normal traffic, stop | Local non-empty PCAPNG file is saved | Pending Npcap/permission verification |
| W-05 | PCAP upload | Upload a known-good `.pcap` or `.pcapng` | File is saved locally and analysis can be started | Pending sample file verification |
| W-06 | TCP decode | Analyze a trace containing TCP | IPs, ports, flags, timestamp and length appear | Pending capture verification |
| W-07 | UDP decode | Analyze a trace containing UDP | IPs, ports, timestamp and length appear | Pending capture verification |
| W-08 | ICMP decode | Analyze a trace containing ICMP | IPs, ICMP type/code, timestamp and length appear | Pending capture verification |
| W-09 | DNS decode | Analyze a trace containing DNS | Query name/type and available response details appear | Pending capture verification |
| W-10 | No-protocol edge case | Analyze a trace without DNS or ICMP | Empty protocol views do not crash | Pending capture verification |
| W-11 | Detection | Apply rules to captured data | Alerts appear only when thresholds are observed, with evidence | Pending capture verification |
| W-12 | PDF export | Open Reports and download PDF | PDF opens and includes current capture statistics/findings | Pending host verification |
| W-13 | Packet CSV | Download packet CSV | Rows match the analyzed packet table | Pending host verification |
| W-14 | Alert CSV | Download alert CSV | Current alert rows/headers are exported | Pending host verification |
| W-15 | Bad file handling | Upload empty, malformed or unsupported file | Friendly error shown; app remains usable | Pending host verification |
| W-16 | Permission handling | Attempt capture without capture rights (only in a safe test setup) | Actionable Npcap/permission message, no silent success | Pending host verification |

## Verification boundary

A development container cannot validate the user's specific Windows Npcap driver, Wi-Fi/Ethernet adapter, Windows permission policy or browser environment. The code can be syntax-checked and the rule/statistics modules can be unit-tested here, but the live-capture acceptance tests above must be completed on the destination computer. Mark a test as **Pass** only after observing the expected result on that computer.

## Record results

For your final college demonstration, add the date, Windows version, Python version, Wireshark/TShark version, Npcap version and the test result for each W-01 through W-16. Do not include private packet contents or real personal DNS/IP information in the report.
