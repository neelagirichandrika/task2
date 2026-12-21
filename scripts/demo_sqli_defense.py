r"""
Educational script comparing unsafe SQL string concatenation vs.
our safe parameterized SQLAlchemy query (NEVER executed against PostgreSQL).

Run locally:
    .\.venv\Scripts\python.exe -m scripts.demo_sqli_defense
"""

import uuid

from sqlalchemy.dialects import postgresql

from app.security.sql_safety import build_safe_search_statement


def main() -> None:
    fake_owner_id = uuid.UUID("11111111-1111-1111-1111-111111111111")
    attack_payload = "' OR '1'='1' --"

    print("=== 1. UNSAFE string concatenation (DO NOT DO THIS) ===")
    unsafe_sql = (
        f"SELECT * FROM secrets "
        f"WHERE owner_id = '{fake_owner_id}' "
        f"AND title ILIKE '%{attack_payload}%'"
    )
    print(unsafe_sql)
    print("Problem: The attacker broke out of quotes and bypassed owner_id!\n")

    print("=== 2. SAFE parameterized SQLAlchemy query (what our API runs) ===")
    stmt = build_safe_search_statement(fake_owner_id, attack_payload, limit=20)
    compiled = stmt.compile(dialect=postgresql.dialect())
    print("SQL template :", compiled)
    print("Bound params :", compiled.params)
    print("Why it's safe: PostgreSQL receives SQL and data separately.")
    print("The payload is matched ONLY as literal text inside title.")


if __name__ == "__main__":
    main()
