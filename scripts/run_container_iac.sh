#!/usr/bin/env bash
# Fase 6: Checkov (Terraform y Dockerfile), OPA y, si hay Docker, build + Trivy de la imagen.
# Requisitos: checkov (pip install --require-hashes -r requirements-iac.lock), opa y trivy
# (scripts/install_tools.sh opa; scripts/install_tools.sh trivy). Ejecutar desde la raíz del repo.
set -uo pipefail
mkdir -p reports/iac reports/opa reports/container

echo "== 1. Checkov: Terraform inseguro (debe FALLAR) y corregido (debe PASAR) =="
checkov -d infra/insecure --framework terraform --compact --quiet > reports/iac/checkov-insecure.txt 2>&1; echo "insecure exit=$?"
checkov -d infra/insecure --framework terraform --compact --quiet -o json > reports/iac/checkov-insecure.json 2>/dev/null
checkov -d infra/secure --framework terraform --compact --quiet > reports/iac/checkov-secure.txt 2>&1; echo "secure exit=$?"
checkov -d infra/secure --framework terraform --compact --quiet -o json > reports/iac/checkov-secure.json 2>/dev/null
grep -E "Passed checks" reports/iac/checkov-insecure.txt reports/iac/checkov-secure.txt
echo "== 1b. Checkov: Dockerfile =="
checkov -f Dockerfile --framework dockerfile --compact --quiet > reports/iac/checkov-dockerfile.txt 2>&1; echo "Dockerfile exit=$?"
checkov -f infra/insecure/Dockerfile.insecure --framework dockerfile --compact --quiet > reports/iac/checkov-dockerfile-insecure.txt 2>&1; echo "Dockerfile.insecure exit=$?"
grep -E "Passed checks" reports/iac/checkov-dockerfile.txt reports/iac/checkov-dockerfile-insecure.txt

echo "== 2. OPA =="
opa test policy/opa -v > reports/opa/opa-test.txt 2>&1; tail -1 reports/opa/opa-test.txt
python3 scripts/dockerfile_to_json.py Dockerfile > reports/opa/dockerfile-real.json
for caso in allowed denied; do
  opa eval --fail-defined -d policy/opa -i policy/inputs/$caso.json 'data.appsec.container.deny[_]' --format pretty > reports/opa/eval-$caso.txt 2>&1
  echo "entrada $caso: exit=$?  (0 = permitida, 1 = denegada)"
done
opa eval --fail-defined -d policy/opa -i reports/opa/dockerfile-real.json 'data.appsec.container.deny[_]' --format pretty > reports/opa/eval-dockerfile-real.txt 2>&1
echo "Dockerfile real: exit=$?"

echo "== 3. Imagen: build + Trivy (requiere Docker) =="
if command -v docker >/dev/null 2>&1 && command -v trivy >/dev/null 2>&1; then
  docker build -t appsec-api-lab:local . | tee reports/container/docker-build.txt | tail -3
  trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format table -o reports/container/trivy-image.txt appsec-api-lab:local
  trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format json -o reports/container/trivy-image.json appsec-api-lab:local
  python3 scripts/ci_gates.py trivy reports/container/trivy-image.json
else
  echo "docker o trivy no están disponibles; se omite esta sección"
fi
