from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_key(doc_key: str) -> str:
    raw = "".join(ch for ch in (doc_key or "").strip().lower() if ch.isalnum() or ch in {"-", "_"})
    if not raw:
        raise ValueError("invalid_doc_key")
    return raw[:80]


@dataclass(frozen=True)
class SnapshotMeta:
    snapshot_number: int
    change_summary: str
    created_at: str
    payload_sha256: str
    chain_hash: str


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class SecureDocStore:
    def __init__(self, base_dir: str | None = None):
        root = base_dir or os.environ.get("KURUD_SECURE_HOME") or str(Path.home() / ".kurud_secure_store")
        self.base = Path(root).expanduser().resolve()
        self.docs = self.base / "docs"
        self.docs.mkdir(parents=True, exist_ok=True)
        self._fernet = Fernet(self._load_or_create_master_key())

    def _master_key_path(self) -> Path:
        return self.base / "master.key"

    def _load_or_create_master_key(self) -> bytes:
        from_env = os.environ.get("KURUD_MASTER_KEY", "").strip()
        if from_env:
            key = from_env.encode("utf-8")
            Fernet(key)
            return key
        path = self._master_key_path()
        if path.exists():
            key = path.read_text(encoding="utf-8").strip().encode("utf-8")
            Fernet(key)
            return key
        key = Fernet.generate_key()
        _atomic_write_text(path, key.decode("utf-8"))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return key

    def init_store(self) -> dict:
        return {"ok": True, "base_dir": str(self.base), "created_at": _utc_now_iso()}

    def _doc_dir(self, doc_key: str) -> Path:
        return self.docs / _safe_key(doc_key)

    def _meta_path(self, doc_key: str) -> Path:
        return self._doc_dir(doc_key) / "meta.json"

    def _snapshots_dir(self, doc_key: str) -> Path:
        return self._doc_dir(doc_key) / "snapshots"

    def create_document(self, doc_key: str, title: str = "") -> dict:
        key = _safe_key(doc_key)
        d = self._doc_dir(key)
        d.mkdir(parents=True, exist_ok=True)
        self._snapshots_dir(key).mkdir(parents=True, exist_ok=True)
        meta = {
            "doc_key": key,
            "title": (title or key)[:200],
            "created_at": _utc_now_iso(),
            "updated_at": _utc_now_iso(),
            "latest_snapshot": 0,
            "latest_chain_hash": "",
        }
        _atomic_write_text(self._meta_path(key), json.dumps(meta, ensure_ascii=False, indent=2))
        return {"ok": True, "document": meta}

    def _load_meta(self, doc_key: str) -> dict:
        path = self._meta_path(doc_key)
        if not path.exists():
            raise FileNotFoundError("document_not_found")
        return json.loads(path.read_text(encoding="utf-8"))

    def _save_meta(self, doc_key: str, meta: dict) -> None:
        _atomic_write_text(self._meta_path(doc_key), json.dumps(meta, ensure_ascii=False, indent=2))

    def _snapshot_path(self, doc_key: str, snapshot_number: int) -> Path:
        return self._snapshots_dir(doc_key) / f"{int(snapshot_number):06d}.json"

    def _load_snapshot_record(self, doc_key: str, snapshot_number: int) -> dict:
        p = self._snapshot_path(doc_key, snapshot_number)
        if not p.exists():
            raise FileNotFoundError("snapshot_not_found")
        return json.loads(p.read_text(encoding="utf-8"))

    def _calc_chain_hash(self, prev_chain_hash: str, payload_sha256: str, snapshot_number: int) -> str:
        raw = f"{prev_chain_hash}:{payload_sha256}:{int(snapshot_number)}".encode("utf-8")
        return _sha256_hex(raw)

    def save_version(self, doc_key: str, content: str, change_summary: str = "") -> dict:
        key = _safe_key(doc_key)
        meta = self._load_meta(key)
        snap_no = int(meta.get("latest_snapshot") or 0) + 1
        payload = {
            "doc_key": key,
            "snapshot_number": snap_no,
            "content": str(content or ""),
            "created_at": _utc_now_iso(),
        }
        payload_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        sha256 = _sha256_hex(payload_bytes)
        prev_chain_hash = str(meta.get("latest_chain_hash") or "")
        chain_hash = self._calc_chain_hash(prev_chain_hash, sha256, snap_no)
        token = self._fernet.encrypt(payload_bytes)
        snap_record = {
            "snapshot_number": snap_no,
            "change_summary": str(change_summary or "")[:255],
            "created_at": payload["created_at"],
            "payload_sha256": sha256,
            "prev_chain_hash": prev_chain_hash,
            "chain_hash": chain_hash,
            "encrypted_payload": base64.b64encode(token).decode("ascii"),
        }
        snap_path = self._snapshot_path(key, snap_no)
        _atomic_write_text(snap_path, json.dumps(snap_record, ensure_ascii=False, indent=2))
        meta["latest_snapshot"] = snap_no
        meta["latest_chain_hash"] = chain_hash
        meta["updated_at"] = _utc_now_iso()
        self._save_meta(key, meta)
        return {"ok": True, "snapshot": snap_record}

    def list_snapshots(self, doc_key: str) -> list[SnapshotMeta]:
        key = _safe_key(doc_key)
        self._load_meta(key)
        rows: list[SnapshotMeta] = []
        for p in sorted(self._snapshots_dir(key).glob("*.json"), reverse=True):
            data = json.loads(p.read_text(encoding="utf-8"))
            rows.append(
                SnapshotMeta(
                    snapshot_number=int(data.get("snapshot_number") or 0),
                    change_summary=str(data.get("change_summary") or ""),
                    created_at=str(data.get("created_at") or ""),
                    payload_sha256=str(data.get("payload_sha256") or ""),
                    chain_hash=str(data.get("chain_hash") or ""),
                )
            )
        return rows

    def verify_chain(self, doc_key: str, upto_snapshot: int | None = None) -> dict:
        key = _safe_key(doc_key)
        meta = self._load_meta(key)
        latest = int(meta.get("latest_snapshot") or 0)
        target = latest if upto_snapshot is None else min(latest, int(upto_snapshot))
        expected_prev = ""
        for num in range(1, target + 1):
            rec = self._load_snapshot_record(key, num)
            payload_sha256 = str(rec.get("payload_sha256") or "")
            prev_chain = str(rec.get("prev_chain_hash") or "")
            chain_hash = str(rec.get("chain_hash") or "")
            if int(rec.get("snapshot_number") or 0) != num:
                return {"ok": False, "checked": num - 1, "broken_at": num, "error": "snapshot_number_mismatch"}
            if prev_chain != expected_prev:
                return {"ok": False, "checked": num - 1, "broken_at": num, "error": "prev_chain_hash_mismatch"}
            expected_chain = self._calc_chain_hash(prev_chain, payload_sha256, num)
            if not hmac.compare_digest(chain_hash, expected_chain):
                return {"ok": False, "checked": num - 1, "broken_at": num, "error": "chain_hash_mismatch"}
            expected_prev = chain_hash
        return {"ok": True, "checked": target, "latest_snapshot": latest, "latest_chain_hash": expected_prev}

    def recover(self, doc_key: str, snapshot_number: int) -> dict:
        key = _safe_key(doc_key)
        self._load_meta(key)
        verify = self.verify_chain(key, upto_snapshot=int(snapshot_number))
        if not verify.get("ok"):
            raise ValueError(str(verify.get("error") or "chain_verify_failed"))
        data = self._load_snapshot_record(key, int(snapshot_number))
        token = base64.b64decode(str(data.get("encrypted_payload") or "").encode("ascii"))
        try:
            payload_bytes = self._fernet.decrypt(token)
        except InvalidToken as exc:
            raise ValueError("decrypt_failed") from exc
        expected = str(data.get("payload_sha256") or "")
        actual = _sha256_hex(payload_bytes)
        if not hmac.compare_digest(expected, actual):
            raise ValueError("integrity_check_failed")
        payload = json.loads(payload_bytes.decode("utf-8"))
        return {
            "ok": True,
            "doc_key": key,
            "snapshot_number": int(data.get("snapshot_number") or 0),
            "content": str(payload.get("content") or ""),
            "created_at": str(payload.get("created_at") or ""),
        }
