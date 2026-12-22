
# LiveWire CAN-Bus Log Analyzer

A lightweight, zero-dependency Python utility to parse raw CAN-bus captures (`.log`, `.csv`, `.txt` from `candump`, SavvyCAN, or PCAN-View) from a Harley-Davidson LiveWire.

### What It Does
* Extracts all unique CAN Arbitration IDs
* Ranks frames by frequency to separate normal heartbeat traffic from rare fault/status frames
* Flags **Static** vs. **Dynamic** payloads to isolate live sensor and BMS data

### Usage
```bash
python3 livewire_can_analyzer.py path/to/can_log.txt
```
