import contextlib
import io
import os
import tempfile
import unittest

import livewire_can_analyzer as analyzer


class TestUdsNegativeResponseParsing(unittest.TestCase):
    def test_valid_single_frame_with_padding(self):
        self.assertEqual(analyzer.parse_uds_negative_response("037F223100000000"), ("22", "31"))

    def test_valid_four_byte_payload_lowercase(self):
        self.assertEqual(analyzer.parse_uds_negative_response("037f2733"), ("27", "33"))

    def test_rejects_non_03_pci_byte(self):
        # Prevents false positives on telemetry frames with 0x7F (127) at byte 2
        self.assertIsNone(analyzer.parse_uds_negative_response("047F223100000000"))
        self.assertIsNone(analyzer.parse_uds_negative_response("107F223100000000"))
        self.assertIsNone(analyzer.parse_uds_negative_response("007F223100000000"))

    def test_rejects_non_7f_second_byte(self):
        self.assertIsNone(analyzer.parse_uds_negative_response("0362F19000000000"))

    def test_rejects_short_payload(self):
        self.assertIsNone(analyzer.parse_uds_negative_response("037F22"))
        self.assertIsNone(analyzer.parse_uds_negative_response("037F"))
        self.assertIsNone(analyzer.parse_uds_negative_response(""))


class TestAnalyzeCanLog(unittest.TestCase):
    def _run_analyzer(self, lines):
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as tmp:
            tmp.write("\n".join(lines) + "\n")
            tmp_path = tmp.name

        buffer = io.StringIO()
        try:
            with contextlib.redirect_stdout(buffer):
                analyzer.analyze_can_log(tmp_path)
        finally:
            os.remove(tmp_path)
        return buffer.getvalue()

    def test_detects_aggregates_and_translates_faults(self):
        lines = [
            "can0 18FF50E5 [8] 01 7F 22 31 00 00 00 00",  # Telemetry false positive (byte 1 != 0x03)
            "can0 7E8 [8] 03 7F 22 31 00 00 00 00",
            "can0 7E8 [8] 03 7F 22 31 AA AA AA AA",  # Same triple, different padding
            "can0 7E8 [8] 03 7F 22 31 55 55 55 55",  # Same triple -> Count 3
            "can0 7E8#037f273300000000",  # Compact lowercase format -> Security Access Denied
            "can0 7E9 [8] 03 7F 10 11 00 00 00 00",  # Service Not Supported
            "can0 7E9 [8] 03 7F 31 22 00 00 00 00",  # Conditions Not Correct
            "can0 7EA [8] 03 7F 19 FF 00 00 00 00",  # Unknown NRC
            "can0 7EB [3] 03 7F 22",  # Short frame safely ignored
        ]

        output = self._run_analyzer(lines)

        self.assertIn("--- LiveWire CAN-Bus Summary (5 Unique IDs Found) ---", output)
        self.assertIn("--- Detected UDS Faults (7 Total, 5 Unique) ---", output)
        self.assertNotIn("0x18FF50E5   | ", output.split("--- Detected UDS Faults")[1])

        fault_section = output.split("--- Detected UDS Faults (7 Total, 5 Unique) ---")[1]
        rows = [line for line in fault_section.splitlines() if line.startswith("0x")]
        self.assertEqual(len(rows), 5)

        # Highest count triple should appear first
        self.assertIn("0x7E8", rows[0])
        self.assertIn("| 3        |", rows[0])
        self.assertIn("0x22", rows[0])
        self.assertIn("0x31", rows[0])
        self.assertIn("Request Out of Range", rows[0])

        self.assertIn("Security Access Denied", fault_section)
        self.assertIn("Service Not Supported", fault_section)
        self.assertIn("Conditions Not Correct", fault_section)
        self.assertIn("Unknown NRC", fault_section)

    def test_no_faults_prints_empty_section_message(self):
        lines = [
            "can0 18FF50E5 [8] 01 02 03 04 05 06 07 08",
            "can0 18FF50E5 [8] 04 7F 22 31 00 00 00 00",  # Non-0x03 PCI byte
        ]

        output = self._run_analyzer(lines)

        self.assertIn("--- LiveWire CAN-Bus Summary (1 Unique IDs Found) ---", output)
        self.assertIn("--- Detected UDS Faults ---", output)
        self.assertIn("No UDS negative responses detected.", output)

    def test_missing_file_error_preserved(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            analyzer.analyze_can_log("/nonexistent/path/does_not_exist.log")
        self.assertIn("Error: Could not find '/nonexistent/path/does_not_exist.log'", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
