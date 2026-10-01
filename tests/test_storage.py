import os
import tempfile
import shutil
from core.storage import StorageManager
from core.scanner import WifiScanner

def test_storage_save_and_retrieve():
    temp_dir = tempfile.mkdtemp()
    try:
        storage = StorageManager(base_dir=temp_dir, db_name="test.db")
        scanner = WifiScanner(use_mock=True)
        aps = scanner.scan()

        json_path = storage.save_scan(aps)
        assert os.path.exists(json_path)

        stored_aps = storage.get_all_stored_aps()
        assert len(stored_aps) == len(aps)

        # Test scan count increment on second scan
        storage.save_scan(aps)
        stored_aps_updated = storage.get_all_stored_aps()
        assert stored_aps_updated[0]["scan_count"] == 2

    finally:
        shutil.rmtree(temp_dir)
