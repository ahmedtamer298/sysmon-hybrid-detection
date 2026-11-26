
from pathlib import Path
import sqlite3


PROJECT_ROOT = Path(__file__).resolve().parent.parent

SCHEMA_FILE = PROJECT_ROOT / "storage" / "schema.sql"
DATABASE_FILE = PROJECT_ROOT / "data" / "sysmon.db"

SUPPORTED_VERSIONS = (1, 2)


def main():

    DATABASE_FILE.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_FILE)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        version = connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0]

        if version == 0:

            if not SCHEMA_FILE.is_file():
                raise FileNotFoundError("schema.sql not found")

            print("Creating new database...")

            schema = SCHEMA_FILE.read_text(encoding="utf-8")

            connection.executescript(
                "BEGIN IMMEDIATE;\n" + schema
            )

            version = connection.execute(
                "PRAGMA user_version"
            ).fetchone()[0]

        elif version in SUPPORTED_VERSIONS:

            print("Existing database detected.")
            print("Schema will not be overwritten.")

        else:
            raise RuntimeError(
                f"Unsupported schema version: {version}"
            )

        if version not in SUPPORTED_VERSIONS:
            raise RuntimeError("Invalid schema version")

        required_tables = {
            "import_batches",
            "staging_events"
        }

        if version == 2:
            required_tables.add("events")

        existing_tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table'"
            )
        }

        missing = required_tables - existing_tables

        if missing:
            raise RuntimeError(
                f"Missing tables: {sorted(missing)}"
            )

        foreign_keys = connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0]

        if foreign_keys != 1:
            raise RuntimeError("Foreign keys disabled")

        connection.commit()

        print("\n" + "=" * 50)
        print("DATABASE VERIFICATION SUMMARY")
        print("=" * 50)

        print("Database:", DATABASE_FILE.name)
        print("Schema version:", version)
        print("Foreign keys enabled:", bool(foreign_keys))

        print("\nTABLES:")

        for table in sorted(required_tables):
            print("-", table)

        staging_count = connection.execute(
            "SELECT COUNT(*) FROM staging_events"
        ).fetchone()[0]

        print("\nStaging events:", staging_count)

        if version == 2:

            events_count = connection.execute(
                "SELECT COUNT(*) FROM events"
            ).fetchone()[0]

            print("Final events:", events_count)

        print("Database verification: PASSED")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":
    main()
