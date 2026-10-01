import re
from typing import Dict, Any, List

class SecurityAnalyzer:
    """Analyzes Wi-Fi AP capabilities and estimates security risk."""

    @staticmethod
    def analyze(ap_info: Dict[str, Any]) -> Dict[str, Any]:
        """
        Input ap_info example:
        {
            "bssid": "00:11:22:33:44:55",
            "ssid": "MyWiFi",
            "rssi": -65,
            "frequency": 2412,
            "capabilities": "[WPA2-PSK-CCMP][WPS][ESS]"
        }
        """
        capabilities = ap_info.get("capabilities", "") or ""
        ssid = ap_info.get("ssid", "") or ""

        flags = {
            "is_open": False,
            "has_wep": False,
            "has_wpa": False,
            "has_wpa2": False,
            "has_wpa3": False,
            "has_wps": False,
            "has_tkip": False,
            "is_hidden": not bool(ssid.strip()),
            "risk_score": 0, # 0 (safe/high security) to 100 (critical risk)
            "risk_level": "LOW",
            "vulnerabilities": []
        }

        cap_upper = capabilities.upper()

        if "WPS" in cap_upper:
            flags["has_wps"] = True
            flags["vulnerabilities"].append("WPS Enabled (Susceptible to Pixie Dust / Brute Force attacks)")

        if "WEP" in cap_upper:
            flags["has_wep"] = True
            flags["vulnerabilities"].append("WEP Encryption (Severely broken protocol, easy IV crack)")

        if "TKIP" in cap_upper:
            flags["has_tkip"] = True
            flags["vulnerabilities"].append("TKIP Cipher (Depreciated & vulnerable cipher)")

        if "WPA3" in cap_upper or "SAE" in cap_upper:
            flags["has_wpa3"] = True

        if "WPA2" in cap_upper or "RSN" in cap_upper:
            flags["has_wpa2"] = True

        if "WPA" in cap_upper and not flags["has_wpa2"] and not flags["has_wpa3"]:
            flags["has_wpa"] = True
            flags["vulnerabilities"].append("WPA1 Legacy (Weak security protocol)")

        # Determine if OPEN network
        if not flags["has_wep"] and not flags["has_wpa"] and not flags["has_wpa2"] and not flags["has_wpa3"]:
            if "ESS" in cap_upper or cap_upper == "" or "OPEN" in cap_upper:
                flags["is_open"] = True
                flags["vulnerabilities"].append("Unencrypted Network (No password, traffic sniffer risk)")

        if flags["is_hidden"]:
            flags["vulnerabilities"].append("Hidden SSID (Beacon cloaking, vulnerable to probe sniffing)")

        # Calculate Risk Score & Risk Level
        score = 0
        if flags["is_open"]:
            score += 90
        if flags["has_wep"]:
            score += 95
        if flags["has_wpa"]:
            score += 60
        if flags["has_tkip"]:
            score += 25
        if flags["has_wps"]:
            score += 40
        if flags["is_hidden"]:
            score += 15

        flags["risk_score"] = min(100, score)

        if flags["risk_score"] >= 75:
            flags["risk_level"] = "CRITICAL"
        elif flags["risk_score"] >= 45:
            flags["risk_level"] = "HIGH"
        elif flags["risk_score"] >= 20:
            flags["risk_level"] = "MEDIUM"
        else:
            flags["risk_level"] = "LOW"

        # Form concise summary string
        sec_types = []
        if flags["is_open"]:
            sec_types.append("OPEN")
        if flags["has_wep"]:
            sec_types.append("WEP")
        if flags["has_wpa"]:
            sec_types.append("WPA")
        if flags["has_wpa2"]:
            sec_types.append("WPA2")
        if flags["has_wpa3"]:
            sec_types.append("WPA3")

        summary = "/".join(sec_types) if sec_types else "UNKNOWN"
        if flags["has_wps"]:
            summary += " + WPS"

        flags["summary"] = summary
        return flags

    @staticmethod
    def get_signal_bar(rssi: int) -> str:
        """Returns visual signal representation and quality rating."""
        if rssi >= -50:
            return "[██████████] Excellent"
        elif rssi >= -60:
            return "[████████░░] Good"
        elif rssi >= -70:
            return "[██████░░░░] Fair"
        elif rssi >= -80:
            return "[████░░░░░░] Weak"
        else:
            return "[██░░░░░░░░] Very Poor"
