from __future__ import annotations

import argparse
import json
import sys

from .store import SecureDocStore


def _print(data) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="kurud-secure")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init")

    p_create = sub.add_parser("create")
    p_create.add_argument("--doc-key", required=True)
    p_create.add_argument("--title", default="")

    p_save = sub.add_parser("save")
    p_save.add_argument("--doc-key", required=True)
    p_save.add_argument("--content", required=True)
    p_save.add_argument("--summary", default="")

    p_list = sub.add_parser("list")
    p_list.add_argument("--doc-key", required=True)

    p_verify = sub.add_parser("verify")
    p_verify.add_argument("--doc-key", required=True)
    p_verify.add_argument("--upto", type=int, default=None)

    p_recover = sub.add_parser("recover")
    p_recover.add_argument("--doc-key", required=True)
    p_recover.add_argument("--snapshot", required=True, type=int)

    args = parser.parse_args(argv)
    store = SecureDocStore()

    try:
        if args.cmd == "init":
            _print(store.init_store())
            return 0
        if args.cmd == "create":
            _print(store.create_document(doc_key=args.doc_key, title=args.title))
            return 0
        if args.cmd == "save":
            _print(store.save_version(doc_key=args.doc_key, content=args.content, change_summary=args.summary))
            return 0
        if args.cmd == "list":
            _print({"ok": True, "items": [x.__dict__ for x in store.list_snapshots(args.doc_key)]})
            return 0
        if args.cmd == "verify":
            _print(store.verify_chain(doc_key=args.doc_key, upto_snapshot=args.upto))
            return 0
        if args.cmd == "recover":
            _print(store.recover(doc_key=args.doc_key, snapshot_number=args.snapshot))
            return 0
        return 2
    except Exception as exc:  # noqa: BLE001
        _print({"ok": False, "error": str(exc)})
        return 1


if __name__ == "__main__":
    sys.exit(main())
