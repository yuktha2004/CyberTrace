"""Initialize the CyberTrace production database."""

import os

from sqlalchemy import inspect, text
from app.core.database import Base, engine
import app.models


def initialize_database():
    if os.getenv("CYBERTRACE_ENV") != "production":
        raise RuntimeError(
            "Cloud initialization requires production mode."
        )

    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))

    Base.metadata.create_all(bind=engine)

    expected = {
        "users",
        "evidence",
        "evidence_analysis",
        "threat_indicators",
    }

    actual = set(inspect(engine).get_table_names())
    missing = expected - actual

    if missing:
        raise RuntimeError(
            f"Missing database tables: {sorted(missing)}"
        )

    print("CyberTrace database initialized successfully.")


if __name__ == "__main__":
    initialize_database()
