import sqlite3
from datetime import datetime, timezone
from configuration import load_config


def get_database_path():
    return load_config()["database"]


def initialize_database():
    database_path = get_database_path()
    database_path.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(database_path) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS files (
                file_path TEXT PRIMARY KEY,
                file_hash TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                recorded_at TEXT NOT NULL
            )
        """)


def baseline_exists():
    initialize_database()

    with sqlite3.connect(get_database_path()) as connection:
        result = connection.execute(
            "SELECT COUNT(*) FROM files"
        ).fetchone()

    return result[0] > 0


def create_baseline(scan_results):
    initialize_database()

    if not scan_results:
        raise ValueError("Cannot create an empty baseline.")

    if baseline_exists():
        raise RuntimeError(
            "A baseline already exists. Refusing to overwrite it."
        )

    recorded_at = datetime.now(timezone.utc).isoformat()

    records = [
        (
            file_path,
            information["hash"],
            information["size"],
            recorded_at
        )
        for file_path, information in scan_results.items()
    ]

    with sqlite3.connect(get_database_path()) as connection:
        connection.executemany("""
            INSERT INTO files
            (file_path, file_hash, file_size, recorded_at)
            VALUES (?, ?, ?, ?)
        """, records)

    return len(records)


def get_baseline():
    initialize_database()

    with sqlite3.connect(get_database_path()) as connection:
        rows = connection.execute("""
            SELECT file_path, file_hash, file_size, recorded_at
            FROM files
        """).fetchall()

    return {
        row[0]: {
            "hash": row[1],
            "size": row[2],
            "recorded_at": row[3]
        }
        for row in rows
    }