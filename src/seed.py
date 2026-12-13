"""Creates the sample SQLite database used by the demo."""
import sqlite3
from contextlib import closing
from pathlib import Path

TABLES = {
    "sales_orders": (
        "order_id INTEGER, customer_id INTEGER, amount REAL, region TEXT",
        [(1, 101, 250.0, "north"), (2, 102, 480.5, "south"), (3, 103, 120.0, "east")],
    ),
    "customers": (
        "customer_id INTEGER, name TEXT, email TEXT, phone TEXT, country TEXT",
        [(101, "Asha Rao", "asha@example.com", "9990001111", "IN"),
         (102, "John Smith", "john@example.com", "9990002222", "US"),
         (103, "Mei Chen", "mei@example.com", "9990003333", "SG")],
    ),
    "hr_salaries": (
        "employee_id INTEGER, name TEXT, salary INTEGER, department TEXT",
        [(1, "Ravi Kumar", 85000, "engineering"), (2, "Sara Khan", 92000, "finance"),
         (3, "Tom Brown", 78000, "analytics")],
    ),
    "globex_orders": (
        "order_id INTEGER, product TEXT, quantity INTEGER, amount REAL",
        [(1, "sensor", 10, 500.0), (2, "gateway", 2, 900.0)],
    ),
}


def seed(db_path="data/analytics.db"):
    Path(db_path).parent.mkdir(exist_ok=True)
    with closing(sqlite3.connect(db_path)) as conn:
        for table, (columns, rows) in TABLES.items():
            conn.execute(f"DROP TABLE IF EXISTS {table}")
            conn.execute(f"CREATE TABLE {table} ({columns})")
            placeholders = ", ".join("?" * len(rows[0]))
            conn.executemany(f"INSERT INTO {table} VALUES ({placeholders})", rows)
        conn.commit()


if __name__ == "__main__":
    seed()
    print("database created: data/analytics.db")