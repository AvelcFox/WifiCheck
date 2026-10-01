import json
import subprocess
import shutil
from typing import List, Dict, Any
from core.oui import get_vendor
from core.analyzer import SecurityAnalyzer

class WifiScanner:
    """Interface for invoking termux-wifi-scaninfo and parsing Wi-Fi data."""

    def __init__(self, use_mock: bool = False):
        self.use_mock = use_mock

    def is_termux_api_available(self) -> bool:
        """Checks if termux-wifi-scaninfo binary is available in PATH."""
        return shutil.which("termux-wifi-scaninfo") is not None

    def scan(self) -> List[Dict[str, Any]]:
        """Executes scan and returns enriched list of access points."""
        if self.use_mock or not self.is_termux_api_available():
            raw_data = self._get_mock_scan()
        else:
            try:
                result = subprocess.run(
                    ["termux-wifi-scaninfo"],
                    capture_output=True,
                    text=True,
                    timeout=15
                )
                if result.returncode == 0 and result.stdout.strip():
                    raw_data = json.loads(result.stdout)
                else:
                    # Fallback to mock if command returned empty/error (e.g. no location permission or non-Termux)
                    raw_data = self._get_mock_scan()
            except Exception:
                raw_data = self._get_mock_scan()

        processed_aps = []
        for item in raw_data:
            bssid = item.get("bssid", "00:00:00:00:00:00")
            ssid = item.get("ssid", "")
            rssi = item.get("rssi", -100)
            frequency = item.get("frequency", 0)
            capabilities = item.get("capabilities", "")

            vendor = get_vendor(bssid)
            sec_analysis = SecurityAnalyzer.analyze({
                "bssid": bssid,
                "ssid": ssid,
                "rssi": rssi,
                "frequency": frequency,
                "capabilities": capabilities
            })
            signal_bar = SecurityAnalyzer.get_signal_bar(rssi)

            ap_entry = {
                "bssid": bssid,
                "ssid": ssid if ssid else "<Hidden Network>",
                "is_hidden": not bool(ssid.strip()),
                "rssi": rssi,
                "signal_bar": signal_bar,
                "frequency_mhz": frequency,
                "channel": self._frequency_to_channel(frequency),
                "capabilities": capabilities,
                "vendor": vendor,
                "security_analysis": sec_analysis
            }
            processed_aps.append(ap_entry)

        # Sort by risk_score DESC, then rssi DESC
        processed_aps.sort(
            key=lambda x: (x["security_analysis"]["risk_score"], x["rssi"]),
            reverse=True
        )
        return processed_aps

    @staticmethod
    def _frequency_to_channel(freq: int) -> int:
        """Converts frequency in MHz to Wi-Fi channel number."""
        if freq == 2484:
            return 14
        elif 2412 <= freq <= 2472:
            return (freq - 2412) // 5 + 1
        elif 5170 <= freq <= 5825:
            return (freq - 5170) // 5 + 34
        return 0

    @staticmethod
    def _get_mock_scan() -> List[Dict[str, Any]]:
        """Mock scan data for testing or environments where termux-wifi-scaninfo is absent."""
        return [
            {
                "bssid": "00:1A:E9:11:22:33",
                "ssid": "TP-Link_Home_Guest",
                "rssi": -45,
                "frequency": 2412,
                "capabilities": "[ESS]"
            },
            {
                "bssid": "00:1D:AA:44:55:66",
                "ssid": "Office_MikroTik",
                "rssi": -62,
                "frequency": 2437,
                "capabilities": "[WEP][ESS]"
            },
            {
                "bssid": "18:E8:29:77:88:99",
                "ssid": "Ubiquiti_Corporate",
                "rssi": -58,
                "frequency": 5180,
                "capabilities": "[WPA2-PSK-CCMP][WPS][ESS]"
            },
            {
                "bssid": "10:7B:44:AA:BB:CC",
                "ssid": "Keenetic-5541",
                "rssi": -72,
                "frequency": 2462,
                "capabilities": "[WPA3-SAE-CCMP][WPA2-PSK-CCMP][ESS]"
            },
            {
                "bssid": "00:26:86:11:00:22",
                "ssid": "",
                "rssi": -80,
                "frequency": 5240,
                "capabilities": "[WPA2-PSK-CCMP][ESS]"
            }
        ]
