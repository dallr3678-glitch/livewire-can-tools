import re
import sys
from collections import defaultdict

UDS_NRC_CODES = {
    "10": "General Reject",
    "11": "Service Not Supported",
    "12": "Sub-Function Not Supported",
    "13": "Incorrect Message Length Or Invalid Format",
    "14": "Response Too Long",
    "21": "Busy Repeat Request",
    "22": "Conditions Not Correct",
    "24": "Request Sequence Error",
    "25": "No Response From Subnet Component",
    "26": "Failure Prevents Execution Of Requested Action",
    "31": "Request Out of Range",
    "33": "Security Access Denied",
    "35": "Invalid Key",
    "36": "Exceeded Number Of Attempts",
    "37": "Required Time Delay Not Expired",
    "70": "Upload Download Not Accepted",
    "71": "Transfer Data Suspended",
    "72": "General Programming Failure",
    "73": "Wrong Block Sequence Counter",
    "78": "Request Correctly Received-Response Pending",
    "7E": "Sub-Function Not Supported In Active Session",
    "7F": "Service Not Supported In Active Session",
}


def parse_uds_negative_response(raw_bytes):
    """Return (service_id, nrc) hex strings for an ISO-TP single-frame UDS NRC."""
    # Byte 0: PCI (0x03 = Single Frame, length 3), Byte 1: 0x7F, Byte 2: SID, Byte 3: NRC
    normalized = raw_bytes.upper()
    if len(normalized) >= 8 and normalized[0:2] == "03" and normalized[2:4] == "7F":
        return normalized[4:6], normalized[6:8]
    return None


def analyze_can_log(filepath):
    # Matches standard candump or CSV hex formats: e.g., "can0 18FF50E5 [8] 01 02 03..."
    pattern = re.compile(r'\b([0-9A-Fa-f]{3,8})\b.*?(?:\[\d+\]|#)\s*([0-9A-Fa-f\s]+)')
    
    id_counts = defaultdict(int)
    id_payloads = defaultdict(set)
    uds_faults = defaultdict(int)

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
                        uds_fault = parse_uds_negative_response(raw_bytes)
                        if uds_fault:
                            service_id, nrc = uds_fault
                            uds_faults[(can_id, service_id, nrc)] += 1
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

    if not uds_faults:
        print("\n--- Detected UDS Faults ---")
        print("No UDS negative responses detected.")
        return

    total_faults = sum(uds_faults.values())
    print(f"\n--- Detected UDS Faults ({total_faults} Total, {len(uds_faults)} Unique) ---")
    print(f"{'CAN ID':<12} | {'Count':<8} | {'Service ID':<10} | {'NRC':<6} | {'Description'}")
    print("-" * 76)
    for (can_id, service_id, nrc), count in sorted(
        uds_faults.items(), key=lambda x: (-x[1], x[0])
    ):
        description = UDS_NRC_CODES.get(nrc, "Unknown NRC")
        print(f"0x{can_id:<10} | {count:<8} | 0x{service_id:<8} | 0x{nrc:<4} | {description}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python livewire_can_analyzer.py <path_to_can_log.txt>")
    else:
        analyze_can_log(sys.argv[1])
