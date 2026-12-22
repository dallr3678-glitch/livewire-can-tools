import re
import sys
from collections import defaultdict

def analyze_can_log(filepath):
    # Matches standard candump or CSV hex formats: e.g., "can0 18FF50E5 [8] 01 02 03..."
    pattern = re.compile(r'\b([0-9A-Fa-f]{3,8})\b.*?(?:\[\d+\]|#)\s*([0-9A-Fa-f\s]+)')
    
    id_counts = defaultdict(int)
    id_payloads = defaultdict(set)

    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                match = pattern.search(line.strip())
                if match:
                    can_id = match.group(1).upper()
                    # Normalize payload bytes
                    raw_bytes = match.group(2).replace(' ', '').upper()
                    if len(raw_bytes) >= 2 and len(raw_bytes) % 2 == 0:
                        id_counts[can_id] += 1
                        id_payloads[can_id].add(raw_bytes)
    except FileNotFoundError:
        print(f"Error: Could not find '{filepath}'")
        return

    print(f"\n--- LiveWire CAN-Bus Summary ({len(id_counts)} Unique IDs Found) ---")
    print(f"{'CAN ID':<12} | {'Total Frames':<14} | {'Unique Payloads':<16} | {'Behavior'}")
    print("-" * 68)

    for can_id, count in sorted(id_counts.items(), key=lambda x: x[1], reverse=True):
        unique_count = len(id_payloads[can_id])
        behavior = "Static / Constant" if unique_count == 1 else "Dynamic (Changing Data)"
        print(f"0x{can_id:<10} | {count:<14} | {unique_count:<16} | {behavior}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python livewire_can_analyzer.py <path_to_can_log.txt>")
    else:
        analyze_can_log(sys.argv[1])
Use code with caution.
