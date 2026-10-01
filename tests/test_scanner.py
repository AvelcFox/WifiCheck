from core.scanner import WifiScanner

def test_scanner_mock():
    scanner = WifiScanner(use_mock=True)
    aps = scanner.scan()
    assert len(aps) > 0
    first_ap = aps[0]
    assert "bssid" in first_ap
    assert "ssid" in first_ap
    assert "vendor" in first_ap
    assert "security_analysis" in first_ap

def test_frequency_to_channel():
    assert WifiScanner._frequency_to_channel(2412) == 1
    assert WifiScanner._frequency_to_channel(2437) == 6
    assert WifiScanner._frequency_to_channel(2462) == 11
    assert WifiScanner._frequency_to_channel(2484) == 14
    assert WifiScanner._frequency_to_channel(5180) == 36
    assert WifiScanner._frequency_to_channel(5240) == 48
