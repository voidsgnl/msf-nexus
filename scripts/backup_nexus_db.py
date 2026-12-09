#!/usr/bin/env python3

import shutil
import sqlite3
import sys
from pathlib import Path


def backup(source: Path, destination: Path) -> None:
    if not source.is_file():
        raise SystemExit(f"Nexus database not found: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.resolve() == source.resolve():
        raise SystemExit("Backup destination must differ from the source database")

    source_db = sqlite3.connect(source)
    destination_db = sqlite3.connect(destination)
    try:
        source_db.backup(destination_db)
    finally:
        destination_db.close()
        source_db.close()


def restore(source: Path, destination: Path) -> None:
    if not source.is_file():
        raise SystemExit(f"Backup database not found: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit(
            "Usage: python3 scripts/backup_nexus_db.py "
            "<backup|restore> <source_or_backup> <destination>"
        )
    action = sys.argv[1]
    source = Path(sys.argv[2])
    destination = Path(sys.argv[3])
    if action == "backup":
        backup(source, destination)
    elif action == "restore":
        restore(source, destination)
    else:
        raise SystemExit("Action must be 'backup' or 'restore'")


if __name__ == "__main__":
    main()
