from core.oui import get_vendor

def test_get_vendor_known():
    assert get_vendor("00:1A:E9:12:34:56") == "TP-Link"
    assert get_vendor("00:1D:AA:00:11:22") == "MikroTik"
    assert get_vendor("10:7B:44:FF:EE:DD") == "Keenetic"

def test_get_vendor_lowercase():
    assert get_vendor("00:1a:e9:12:34:56") == "TP-Link"

def test_get_vendor_dashes():
    assert get_vendor("00-1A-E9-12-34-56") == "TP-Link"

def test_get_vendor_unknown():
    assert get_vendor("FF:FF:FF:00:00:00") == "Unknown"
    assert get_vendor("") == "Unknown"
    assert get_vendor(None) == "Unknown"
