from core.analyzer import SecurityAnalyzer

def test_analyze_open_network():
    ap = {"ssid": "FreeWiFi", "capabilities": "[ESS]"}
    res = SecurityAnalyzer.analyze(ap)
    assert res["is_open"] is True
    assert res["risk_level"] == "CRITICAL"
    assert res["risk_score"] >= 90
    assert "Unencrypted Network (No password, traffic sniffer risk)" in res["vulnerabilities"]

def test_analyze_wep_network():
    ap = {"ssid": "OldNet", "capabilities": "[WEP][ESS]"}
    res = SecurityAnalyzer.analyze(ap)
    assert res["has_wep"] is True
    assert res["risk_level"] == "CRITICAL"
    assert res["risk_score"] >= 95

def test_analyze_wps_network():
    ap = {"ssid": "HomeRouter", "capabilities": "[WPA2-PSK-CCMP][WPS][ESS]"}
    res = SecurityAnalyzer.analyze(ap)
    assert res["has_wps"] is True
    assert res["has_wpa2"] is True
    assert res["summary"] == "WPA2 + WPS"

def test_analyze_hidden_network():
    ap = {"ssid": "", "capabilities": "[WPA2-PSK-CCMP][ESS]"}
    res = SecurityAnalyzer.analyze(ap)
    assert res["is_hidden"] is True
    assert "Hidden SSID (Beacon cloaking, vulnerable to probe sniffing)" in res["vulnerabilities"]

def test_signal_bars():
    assert "Excellent" in SecurityAnalyzer.get_signal_bar(-40)
    assert "Good" in SecurityAnalyzer.get_signal_bar(-55)
    assert "Fair" in SecurityAnalyzer.get_signal_bar(-65)
    assert "Weak" in SecurityAnalyzer.get_signal_bar(-75)
    assert "Very Poor" in SecurityAnalyzer.get_signal_bar(-90)
