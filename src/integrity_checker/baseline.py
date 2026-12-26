import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


def initialize_database(database_path):
    database_path = Path(database_path)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(database_path)) as connection, connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS files (
                file_path TEXT PRIMARY KEY,
                file_hash TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                recorded_at TEXT NOT NULL
            )
            """
        )


def baseline_exists(database_path):
    initialize_database(database_path)

    with closing(sqlite3.connect(database_path)) as connection:
        result = connection.execute("SELECT COUNT(*) FROM files").fetchone()

    return result[0] > 0


def create_baseline(database_path, scan_results):
    initialize_database(database_path)

    if not scan_results:
        raise ValueError("Cannot create an empty baseline.")

    if baseline_exists(database_path):
        raise RuntimeError("A baseline already exists. Refusing to overwrite it.")

    recorded_at = datetime.now(timezone.utc).isoformat()

    records = [
        (
            file_path,
            information["hash"],
            information["size"],
            recorded_at,
        )
        for file_path, information in scan_results.items()
    ]

    with closing(sqlite3.connect(database_path)) as connection, connection:
        connection.executemany(
            """
            INSERT INTO files
            (file_path, file_hash, file_size, recorded_at)
            VALUES (?, ?, ?, ?)
            """,
            records,
        )

    return len(records)


def get_baseline(database_path):
    initialize_database(database_path)

    with closing(sqlite3.connect(database_path)) as connection:
        rows = connection.execute(
            """
            SELECT file_path, file_hash, file_size, recorded_at
            FROM files
            """
        ).fetchall()

    return {
        row[0]: {
            "hash": row[1],
            "size": row[2],
            "recorded_at": row[3],
        }
        for row in rows
    }
