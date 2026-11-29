#!/usr/bin/env bash
# DEMOSTRACIÓN para la Fase 5: reintroduce 3 defectos en secure/ para que las 3 puertas bloqueen.
# Hacerlo SIEMPRE en una rama de demostración, nunca en main.
set -euo pipefail
python3 - <<'PY'
import pathlib
p = pathlib.Path("secure/app/main.py")
s = p.read_text()

owner_check = '''    if note["owner_id"] != user["id"]:
        raise HTTPException(403, "No tienes acceso a este recurso")
'''
safe_query = '''    rows = conn.execute(
        "SELECT id, title, content FROM notes WHERE owner_id = ? AND title LIKE ?",
        (user["id"], f"%{q}%"),
    ).fetchall()
'''
broken_query = '''    query = f"SELECT id, title, content FROM notes WHERE owner_id = {user['id']} AND title LIKE '%{q}%'"
    rows = conn.execute(query).fetchall()
'''
assert owner_check in s and safe_query in s, "secure/app/main.py no tiene el formato esperado"
p.write_text(s.replace(owner_check, "").replace(safe_query, broken_query))

req = pathlib.Path("secure/requirements.txt")
req.write_text(req.read_text().rstrip("\n") + "\nrequests>=2.0\n")
PY
git add -A
git commit -m "DEMO: reintroduce BOLA, SQLi y una dependencia sin fijar (las puertas deben bloquear)"
git log --oneline -1
