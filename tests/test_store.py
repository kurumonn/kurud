from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from kurud_secure.store import SecureDocStore


class SecureDocStoreTests(unittest.TestCase):
    def test_save_and_recover(self):
        with tempfile.TemporaryDirectory() as td:
            store = SecureDocStore(base_dir=td)
            store.create_document("doc-1", "Doc 1")
            save1 = store.save_version("doc-1", "v1 text", "first")
            self.assertTrue(save1.get("ok"))
            save2 = store.save_version("doc-1", "v2 text", "second")
            self.assertTrue(save2.get("ok"))

            rows = store.list_snapshots("doc-1")
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0].snapshot_number, 2)
            self.assertEqual(rows[1].snapshot_number, 1)

            recovered = store.recover("doc-1", 1)
            self.assertTrue(recovered.get("ok"))
            self.assertEqual(recovered.get("content"), "v1 text")

    def test_verify_chain_and_detect_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            store = SecureDocStore(base_dir=td)
            store.create_document("doc-2", "Doc 2")
            store.save_version("doc-2", "v1", "first")
            store.save_version("doc-2", "v2", "second")
            verified = store.verify_chain("doc-2")
            self.assertTrue(verified.get("ok"))
            self.assertEqual(verified.get("checked"), 2)

            snap2 = Path(td) / "docs" / "doc-2" / "snapshots" / "000002.json"
            raw = json.loads(snap2.read_text(encoding="utf-8"))
            raw["prev_chain_hash"] = "tampered-prev-hash"
            snap2.write_text(json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")

            broken = store.verify_chain("doc-2")
            self.assertFalse(broken.get("ok"))
            self.assertEqual(broken.get("broken_at"), 2)
            self.assertEqual(broken.get("error"), "prev_chain_hash_mismatch")

    def test_recover_fails_on_chain_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            store = SecureDocStore(base_dir=td)
            store.create_document("doc-3", "Doc 3")
            store.save_version("doc-3", "v1", "first")
            store.save_version("doc-3", "v2", "second")

            snap1 = Path(td) / "docs" / "doc-3" / "snapshots" / "000001.json"
            raw = json.loads(snap1.read_text(encoding="utf-8"))
            raw["chain_hash"] = "invalid"
            snap1.write_text(json.dumps(raw, ensure_ascii=False, indent=2), encoding="utf-8")

            with self.assertRaises(ValueError):
                store.recover("doc-3", 2)


if __name__ == "__main__":
    unittest.main()
