# Screenshot Guide for the College Project

Capture screenshots from your actual Windows run. Do not insert fabricated packet counts or example alerts as if they came from a real capture. Blur or crop personal IP addresses, DNS names, device names and other private metadata before submitting or sharing screenshots.

1. **Application home / Dashboard (empty state):** show the NetScope title, navigation and local capture/upload guidance before a capture is loaded.
2. **TShark and interface selection:** on Live Capture, show TShark detected and the adapter list. Hide or blur adapter GUIDs if your institution treats them as private.
3. **Live capture running:** show RUNNING status and elapsed duration while capturing normal authorized traffic.
4. **Capture saved:** show STOPPED status and the generated `.pcapng` filename.
5. **Packet Analysis - TCP:** select TCP and show source/destination, ports, flags, timestamp and length.
6. **Packet Analysis - UDP:** select UDP and show ports and endpoint addresses.
7. **Packet Analysis - ICMP:** select ICMP and show type/code fields. It is acceptable for a capture to contain no ICMP; in that case use an authorized training PCAP with ICMP traffic.
8. **Packet Analysis - DNS:** select DNS and show query name/type and response information where present. DNS is an overlapping application-layer count.
9. **Threat Detection:** show the thresholds, at least one real alert only if the capture actually crossed a threshold, and its supporting evidence. Do not manufacture traffic to force an alert.
10. **Reports page:** show the PDF and two CSV download controls.
11. **PDF report:** open the downloaded PDF and capture the capture information, statistics, top IP tables and alert findings pages.
12. **CSV evidence:** optionally open the packet/alert CSV in Excel or a text editor to show that the exported data corresponds to the selected capture.

## Suggested presentation flow

Dashboard -> Live Capture -> Start -> generate ordinary web/DNS activity -> Stop -> Analyze -> inspect protocol tables -> review any possible alerts -> download PDF/CSV. Keep one screenshot per major requirement so the evaluator can trace the complete workflow.
