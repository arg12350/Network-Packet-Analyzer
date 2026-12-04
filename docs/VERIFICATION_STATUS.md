# Build Verification Status

This file records what was actually checked in the project-generation environment, separate from Windows-only acceptance tests.

## Verified in the build environment

- Python source syntax check: `python -m compileall -q .` - **PASS**.
- Automated unit tests: `python -m pytest -q` - **14 tests PASS**.
- Packet metadata adapter: PyShark-shaped packet objects were used to exercise normalization without a local capture driver - **PASS**.
- Protocol counts and DNS overlap: **PASS**.
- Port-fan-out, DNS rate, ICMP rate, repeated SYN and source-volume rules: **PASS**.
- PDF and CSV generation: **PASS**. A temporary PDF was rendered to images and visually inspected for clipping/overlap; the temporary fixture file is not included in the deliverable.

## Not verified in this environment

The build environment did not have Streamlit, PyShark or TShark/Npcap installed, and package installation could not reach the package index. Therefore the full Streamlit process was not launched here, no physical network adapter was enumerated, and no live TShark capture was performed. Those checks depend on your Windows computer, installed Wireshark/TShark, Npcap, adapter driver and capture permissions.

The application includes explicit runtime checks and error messages for these dependencies, but that is not the same as a successful live capture. Complete the Windows checklist in `TESTING.md` and update the results before claiming those acceptance tests as passed.
