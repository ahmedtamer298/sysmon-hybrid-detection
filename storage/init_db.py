
from pathlib import Path
import sqlite3


# 1. Define project paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent

SCHEMA_FILE = PROJECT_ROOT / "storage" / "schema.sql"

DATABASE_FILE = PROJECT_ROOT / "data" / "sysmon.db"


def main():

    # 2. Check that the SQL schema exists
    if not SCHEMA_FILE.is_file():
        print("ERROR: schema.sql not found!")
        print("Expected:", SCHEMA_FILE)
        return

    # 3. Ensure the data folder exists
    DATABASE_FILE.parent.mkdir(parents=True, exist_ok=True)

    print("Initializing Sysmon SQLite database...")

    # 4. Connect to the database
    connection = sqlite3.connect(DATABASE_FILE)

    try:
        # 5. Enable foreign key enforcement
        connection.execute("PRAGMA foreign_keys = ON")

        # 6. Execute the SQL schema
        schema_sql = SCHEMA_FILE.read_text(encoding="utf-8")
        connection.executescript(schema_sql)

        # 7. Verify that the required tables exist
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' "
                "AND name NOT LIKE 'sqlite_%'"
            )
        }

        required_tables = {
            "import_batches",
            "staging_events"
        }

        missing = required_tables - tables

        if missing:
            raise RuntimeError(
                f"Missing tables: {sorted(missing)}"
            )

        # 8. Check database settings
        version = connection.execute(
            "PRAGMA user_version"
        ).fetchone()[0]

        foreign_keys = connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0]

        if foreign_keys != 1:
            raise RuntimeError("Foreign keys are not enabled")

        # 9. Display results
        print("\n" + "=" * 50)
        print("DATABASE INITIALIZATION SUMMARY")
        print("=" * 50)

        print("Database:", DATABASE_FILE.name)
        print("Schema version:", version)
        print("Foreign keys enabled:", bool(foreign_keys))

        print("\nTABLES CREATED:")

        for table in sorted(required_tables):
            print("-", table)

        print("\nDatabase initialized successfully.")

    finally:
        connection.close()


if __name__ == "__main__":
    main()
