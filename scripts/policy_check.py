"""Evaluación de política del repositorio. Solo librería estándar.

ERROR (bloquea):
  P1 requirements.txt: toda dependencia fijada con ==
  P2 archivos .lock: toda dependencia fijada con == y con --hash
  P3 workflows: acciones fijadas por SHA, permissions declarado y sin write-all,
     sin pull_request_target, sin ${{ }} dentro de bloques run
  P4 sin archivos .env ni *.db versionados
AVISO (no bloquea):
  W1 job de workflow sin timeout-minutes
"""
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CI = os.environ.get("GITHUB_ACTIONS") == "true"
errors, warnings = [], []


def report(level, rule, msg, file=None, line=None):
    (errors if level == "error" else warnings).append((rule, msg, file, line))
    if CI:
        extra = ",".join(x for x in (f"file={file}" if file else "", f"line={line}" if line else "",
                                     f"title={rule}") if x)
        print(f"::{level} {extra}::{msg}")
    else:
        where = f" ({file}:{line})" if file else ""
        print(f"[{'BLOQUEO' if level == 'error' else 'AVISO'}] {rule}: {msg}{where}")


def rel(p):
    return str(p.relative_to(ROOT))


# P1: requirements.txt fijados
PIN = re.compile(r"^[A-Za-z0-9_.\-]+==[A-Za-z0-9_.\-+!]+$")
for req in ROOT.glob("*/requirements.txt"):
    if req.parent.name != "secure":
        continue  # vulnerable/ es el laboratorio aislado, fuera de la política
    for n, line in enumerate(req.read_text().splitlines(), 1):
        s = line.strip()
        if s and not s.startswith("#") and not PIN.match(s):
            report("error", "P1", f"dependencia sin fijar a una versión exacta: '{s}'", rel(req), n)

# P2: archivos .lock con hashes
for lock in list(ROOT.glob("secure/*.lock")) + list(ROOT.glob("*.lock")):
    text = lock.read_text().replace("\\\n", " ")
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        name = s.split()[0]
        if "==" not in name:
            report("error", "P2", f"dependencia sin versión exacta: '{name}'", rel(lock), n)
        elif "--hash=sha256:" not in s:
            report("error", "P2", f"dependencia sin hash: '{name}'", rel(lock), n)

# P3 y W1: workflows
SHA = re.compile(r"@[0-9a-f]{40}(\s|$)")
for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
    lines = wf.read_text().splitlines()
    if not any(re.match(r"^permissions:", l) for l in lines):
        report("error", "P3", "falta 'permissions:' a nivel de workflow (mínimo: contents: read)", rel(wf))
    run_indent = None
    job, job_has_timeout, in_jobs = None, False, False
    for n, l in enumerate(lines, 1):
        indent = len(l) - len(l.lstrip())
        if re.match(r"^\s*permissions:\s*write-all", l):
            report("error", "P3", "permissions: write-all no está permitido", rel(wf), n)
        if "pull_request_target" in l and not l.strip().startswith("#"):
            report("error", "P3", "pull_request_target no está permitido", rel(wf), n)
        m = re.match(r"^\s*-?\s*uses:\s*(\S+)", l)
        if m and not m.group(1).startswith("./") and not SHA.search(l):
            report("error", "P3", f"acción sin fijar a un SHA de commit completo: {m.group(1)}", rel(wf), n)
        if run_indent is not None:
            if l.strip() and indent <= run_indent:
                run_indent = None
            elif "${{" in l:
                report("error", "P3", "expresión ${{ }} dentro de un bloque run (riesgo de inyección)", rel(wf), n)
        m = re.match(r"^(\s*)-?\s*run:\s*[|>]", l)
        if m:
            run_indent = indent
        # W1: jobs
        if l.startswith("jobs:"):
            in_jobs = True
            continue
        if in_jobs and re.match(r"^  [A-Za-z0-9_\-]+:\s*$", l):
            if job and not job_has_timeout:
                report("warning", "W1", f"el job '{job}' no define timeout-minutes", rel(wf))
            job, job_has_timeout = l.strip().rstrip(":"), False
        if in_jobs and job and "timeout-minutes:" in l:
            job_has_timeout = True
    if job and not job_has_timeout:
        report("warning", "W1", f"el job '{job}' no define timeout-minutes", rel(wf))

# P4: archivos que no deben versionarse
try:
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()
    for f in tracked:
        base = os.path.basename(f)
        if (base == ".env" or base.endswith(".db")) and base != ".env.example":
            report("error", "P4", f"archivo que no debe estar en el repositorio: {f}", f)
except (OSError, subprocess.CalledProcessError):
    report("warning", "P4", "no se pudo ejecutar git ls-files; regla P4 omitida")

print(f"\nPolítica: {len(errors)} bloqueos, {len(warnings)} avisos")
sys.exit(1 if errors else 0)
