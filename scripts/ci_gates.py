"""Puertas de CI: decide qué BLOQUEA (::error, exit 1) y qué solo AVISA (::warning).

Uso:
  python scripts/ci_gates.py semgrep reports/ci/semgrep-secure.json
  python scripts/ci_gates.py pip-audit reports/ci/pip-audit.json
Los umbrales salen de policy/gates.json (definidos por la organización).
"""
import json
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
gates = json.loads((ROOT / "policy" / "gates.json").read_text())
CI = os.environ.get("GITHUB_ACTIONS") == "true"
summary = []


def emit(level, msg, file=None, line=None, title=None):
    if CI:
        extra = ",".join(x for x in (f"file={file}" if file else "", f"line={line}" if line else "",
                                     f"title={title}" if title else "") if x)
        print(f"::{level} {extra}::{msg}")
    else:
        where = f" ({file}:{line})" if file else ""
        print(f"[{'BLOQUEO' if level == 'error' else 'AVISO'}] {msg}{where}")
    summary.append(f"- **{'BLOQUEO' if level == 'error' else 'Aviso'}**: {msg}")


def gate_semgrep(path):
    data = json.loads(pathlib.Path(path).read_text())
    errors = [r for r in data["results"] if r["extra"]["severity"] == "ERROR"]
    others = [r for r in data["results"] if r["extra"]["severity"] != "ERROR"]
    for r in others:
        emit("warning", r["extra"]["message"].strip(), r["path"], r["start"]["line"], r["check_id"].split(".")[-1])
    for r in errors:
        emit("error", r["extra"]["message"].strip(), r["path"], r["start"]["line"], r["check_id"].split(".")[-1])
    limit = gates["semgrep_max_error"]
    print(f"Semgrep: {len(errors)} ERROR (umbral {limit}), {len(others)} avisos")
    return len(errors) > limit


def gate_pip_audit(path):
    data = json.loads(pathlib.Path(path).read_text())
    vulns = [(d["name"], d["version"], v["id"], v.get("fix_versions"))
             for d in data["dependencies"] for v in d.get("vulns", [])]
    for name, ver, vid, fix in vulns:
        emit("error", f"{name} {ver} tiene la vulnerabilidad {vid} (corrección: {fix or 'no disponible'})",
             title="pip-audit")
    limit = gates["pip_audit_max_vulns"]
    print(f"pip-audit: {len(vulns)} vulnerabilidades en {len(data['dependencies'])} paquetes (umbral {limit})")
    return len(vulns) > limit


kind, path = sys.argv[1], sys.argv[2]
blocked = {"semgrep": gate_semgrep, "pip-audit": gate_pip_audit}[kind](path)
if os.environ.get("GITHUB_STEP_SUMMARY") and summary:
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write(f"### Puerta {kind}\n" + "\n".join(summary) + "\n")
sys.exit(1 if blocked else 0)
