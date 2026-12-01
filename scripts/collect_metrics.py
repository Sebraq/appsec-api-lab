"""Fase 7: calcula los indicadores a partir de los reportes generados en las ejecuciones.

No inventa nada: si un reporte no existe, el indicador sale como N/D (no disponible).
Uso desde la raíz del repo:  python3 scripts/collect_metrics.py
Salida: reports/metrics/indicadores.md y reports/metrics/indicadores.json
"""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
ND = "N/D"
out = {}


def read(rel):
    p = ROOT / rel
    return p.read_text(errors="replace") if p.exists() else None


def jload(rel):
    t = read(rel)
    return json.loads(t) if t else None


# ---------- Pruebas ----------
secure = read("reports/remediation/regresion-secure.txt") or read("reports/pytest-secure.txt")
if secure:
    passed = re.findall(r"(\d+) passed", secure)
    failed = re.findall(r"(\d+) failed", secure)
    out["tests_secure_passed"] = int(passed[-1]) if passed else ND
    out["tests_secure_failed"] = int(failed[-1]) if failed else 0
    names = re.findall(r"::(test_\w+)(?:\[.*?\])? PASSED", secure)
else:
    out["tests_secure_passed"] = out["tests_secure_failed"] = ND
    names = []

vuln = read("reports/remediation/regresion-sobre-vulnerable.txt")
if vuln:
    f = re.findall(r"(\d+) failed", vuln)
    p = re.findall(r"(\d+) passed", vuln)
    out["regression_on_vulnerable_failed"] = int(f[-1]) if f else 0
    out["regression_on_vulnerable_passed"] = int(p[-1]) if p else 0

# ---------- Cobertura de controles (requisitos R1 a R5) ----------
CONTROLS = {
    "R1 propiedad del recurso (BOLA)": ("test_01", "test_02", "test_d1"),
    "R2 rol admin (acceso por función)": ("test_05", "test_d3"),
    "R3 consulta SQL parametrizada": ("test_04d", "test_04e", "test_d2"),
    "R4 validación de tokens": ("test_03b", "test_03c", "test_03d", "test_03e", "test_d4"),
    "R5 validación de entradas": ("test_04_", "test_04b", "test_04c"),
}
cov = {}
for ctl, prefixes in CONTROLS.items():
    cov[ctl] = sum(1 for n in names if n.startswith(prefixes))
out["controls_tests"] = cov if names else ND
out["controls_covered"] = f"{sum(1 for v in cov.values() if v)}/{len(CONTROLS)}" if names else ND

# ---------- Antes y después (reproducción de defectos) ----------
for key, rel in (("before", "reports/remediation/antes-vulnerable.txt"), ("after", "reports/remediation/despues-secure.txt")):
    t = read(rel)
    if t:
        out[f"{key}_vulnerable"] = len(re.findall(r"\bVULNERABLE\s*$", t, re.M))
        out[f"{key}_corregido"] = len(re.findall(r"\bCORREGIDO\s*$", t, re.M))
        out[f"{key}_funciona"] = len(re.findall(r"\bFUNCIONA\s*$", t, re.M))
        out[f"{key}_roto"] = len(re.findall(r"\bROTO\s*$", t, re.M))

# ---------- Semgrep ----------
for v in ("vulnerable", "secure"):
    d = jload(f"reports/semgrep-{v}.json")
    if d:
        sev = [r["extra"]["severity"] for r in d["results"]]
        out[f"semgrep_{v}"] = {"ERROR": sev.count("ERROR"), "WARNING": sev.count("WARNING"), "total": len(sev)}

# ---------- pip-audit y SBOM ----------
d = jload("reports/pip-audit-secure.json")
if d:
    out["pip_audit"] = {"paquetes": len(d["dependencies"]), "vulnerabilidades": sum(len(x.get("vulns", [])) for x in d["dependencies"])}
d = jload("sbom/sbom-secure.cdx.json")
if d:
    out["sbom_components"] = len(d["components"])

# ---------- Checkov ----------
for v in ("insecure", "secure"):
    d = jload(f"reports/iac/checkov-{v}.json")
    if isinstance(d, list):
        d = d[0]
    if d:
        s = d["summary"]
        out[f"checkov_{v}"] = {"passed": s["passed"], "failed": s["failed"], "skipped": s["skipped"]}

# ---------- OPA ----------
t = read("reports/opa/opa-test.txt")
if t:
    m = re.search(r"PASS: (\d+)/(\d+)", t)
    out["opa_tests"] = f"{m.group(1)}/{m.group(2)}" if m else ND
t = read("reports/opa/eval-denied.txt")
if t:
    out["opa_denied_messages"] = len([l for l in t.splitlines() if re.match(r'^\W*C\d:', l)])

# ---------- Trivy ----------
d = jload("reports/container/trivy-image.json")
tt = read("reports/container/trivy-image.txt")
if d:
    sev = [v["Severity"] for r in d.get("Results", []) for v in (r.get("Vulnerabilities") or [])]
    out["trivy"] = {"CRITICAL": sev.count("CRITICAL"), "HIGH": sev.count("HIGH")}
elif tt:
    m = re.search(r"Total: (\d+) \(HIGH: (\d+), CRITICAL: (\d+)\)", tt)
    out["trivy"] = {"CRITICAL": int(m.group(3)), "HIGH": int(m.group(2))} if m else ND

# ---------- ZAP ----------
zap = {}
for p in sorted((ROOT / "reports/zap").glob("*console*.txt")) if (ROOT / "reports/zap").exists() else []:
    t = p.read_text(errors="replace")
    m = re.search(r"FAIL-NEW: (\d+).*WARN-NEW: (\d+).*PASS: (\d+)", t)
    u = re.search(r"Total of (\d+) URLs", t)
    if m:
        zap[p.name] = {"urls": int(u.group(1)) if u else ND, "fail": int(m.group(1)), "warn": int(m.group(2)), "pass": int(m.group(3))}
out["zap"] = zap or ND

# ---------- Salida ----------
(ROOT / "reports/metrics").mkdir(parents=True, exist_ok=True)
(ROOT / "reports/metrics/indicadores.json").write_text(json.dumps(out, indent=2, ensure_ascii=False))
lines = ["| Indicador | Valor | Fuente |", "|---|---|---|"]
add = lambda k, v, s: lines.append(f"| {k} | {v} | `{s}` |")
add("Pruebas de `secure/`", f"{out['tests_secure_passed']} pasan, {out['tests_secure_failed']} fallan", "reports/remediation/regresion-secure.txt")
if "regression_on_vulnerable_failed" in out:
    add("Regresión sobre `vulnerable/`", f"{out['regression_on_vulnerable_failed']} fallan, {out['regression_on_vulnerable_passed']} pasan", "regresion-sobre-vulnerable.txt")
add("Controles con al menos una prueba que pasa", out["controls_covered"], "regresion-secure.txt")
for k, v in (out["controls_tests"].items() if isinstance(out["controls_tests"], dict) else []):
    add(f"  {k}", f"{v} pruebas", "regresion-secure.txt")
if "before_vulnerable" in out:
    add("Reproducción antes (vulnerable)", f"{out['before_vulnerable']} defectos reproducidos, {out['before_funciona']} usos legítimos funcionan", "antes-vulnerable.txt")
if "after_corregido" in out:
    add("Reproducción después (secure)", f"{out['after_corregido']} defectos corregidos, {out['after_vulnerable']} siguen, {out['after_funciona']} usos legítimos funcionan", "despues-secure.txt")
for v in ("vulnerable", "secure"):
    if f"semgrep_{v}" in out:
        s = out[f"semgrep_{v}"]
        add(f"Semgrep sobre `{v}/`", f"{s['ERROR']} ERROR, {s['WARNING']} WARNING", f"reports/semgrep-{v}.json")
if "pip_audit" in out:
    add("pip-audit", f"{out['pip_audit']['vulnerabilidades']} vulnerabilidades en {out['pip_audit']['paquetes']} paquetes", "reports/pip-audit-secure.json")
if "sbom_components" in out:
    add("SBOM CycloneDX", f"{out['sbom_components']} componentes", "sbom/sbom-secure.cdx.json")
for v in ("insecure", "secure"):
    if f"checkov_{v}" in out:
        s = out[f"checkov_{v}"]
        add(f"Checkov `infra/{v}`", f"{s['passed']} pasan, {s['failed']} fallan, {s['skipped']} omitidos", f"reports/iac/checkov-{v}.json")
if "opa_tests" in out:
    add("OPA pruebas unitarias", out["opa_tests"], "reports/opa/opa-test.txt")
if "opa_denied_messages" in out:
    add("OPA entrada denegada", f"{out['opa_denied_messages']} reglas deny activadas", "reports/opa/eval-denied.txt")
if "trivy" in out:
    add("Trivy sobre la imagen", f"{out['trivy']['CRITICAL']} CRITICAL, {out['trivy']['HIGH']} HIGH" if isinstance(out["trivy"], dict) else ND, "reports/container/trivy-image.*")
if isinstance(out["zap"], dict):
    for name, z in out["zap"].items():
        add(f"ZAP `{name}`", f"{z['urls']} URLs, {z['fail']} FAIL, {z['warn']} WARN, {z['pass']} PASS", f"reports/zap/{name}")
md = "\n".join(lines)
(ROOT / "reports/metrics/indicadores.md").write_text(md + "\n")
print(md)
