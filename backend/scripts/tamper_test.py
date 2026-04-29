"""Verify the audit chain detects tampering."""
import json
import sqlite3
import urllib.request

with urllib.request.urlopen("http://localhost:8000/audit/verify") as r:
    before = json.loads(r.read())
print(f"Before tamper: valid={before['valid']} entries={before['entries']}")
assert before["valid"] is True

con = sqlite3.connect("/workspace/backend/mesh.db")
cur = con.cursor()
cur.execute(
    "SELECT sequence, payload FROM audit_log "
    "WHERE action='REPORT' AND payload LIKE '%BLOCKED%' LIMIT 1"
)
row = cur.fetchone()
assert row, "No BLOCKED report row to tamper"
seq, payload = row
tampered = payload.replace('"BLOCKED"', '"APPROVED"').replace('"CRITICAL"', '"LOW"')
assert tampered != payload, "Replacement was a no-op"
cur.execute("UPDATE audit_log SET payload=? WHERE sequence=?", (tampered, seq))
con.commit()
con.close()
print(f"Tampered audit entry sequence={seq} (changed BLOCKED -> APPROVED)")

with urllib.request.urlopen("http://localhost:8000/audit/verify") as r:
    after = json.loads(r.read())
print(f"After tamper: valid={after['valid']} tampered_at={after['tampered_at']}")
print(f"Message: {after['message']}")
assert after["valid"] is False
assert after["tampered_at"] == seq
print("\n=== TAMPER DETECTION WORKS ===")
