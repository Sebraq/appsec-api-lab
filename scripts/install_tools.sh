#!/usr/bin/env bash
# Instala trivy u opa desde el release oficial de GitHub, verificando un SHA-256 fijado en este archivo.
# NO usa aquasecurity/trivy-action ni setup-trivy: sus etiquetas fueron comprometidas en marzo de 2026
# (GHSA-69fq-xp46-6x23). Al cambiar de versión hay que actualizar versión y hash a la vez.
# Uso: scripts/install_tools.sh trivy|opa [directorio_destino]   (por defecto ~/.local/bin)
set -euo pipefail
TOOL="${1:?uso: install_tools.sh trivy|opa [directorio]}"
DEST="${2:-$HOME/.local/bin}"
mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

case "$TOOL" in
  trivy)
    VER=0.76.2
    SHA=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
    curl -fsSL -o "$TMP/trivy.tgz" "https://github.com/aquasecurity/trivy/releases/download/v${VER}/trivy_${VER}_Linux-64bit.tar.gz"
    echo "${SHA}  ${TMP}/trivy.tgz" | sha256sum -c -
    tar -xzf "$TMP/trivy.tgz" -C "$TMP" trivy
    install -m 0755 "$TMP/trivy" "$DEST/trivy"
    ;;
  opa)
    VER=1.23.0
    SHA=5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a
    curl -fsSL -o "$TMP/opa" "https://github.com/open-policy-agent/opa/releases/download/v${VER}/opa_linux_amd64_static"
    echo "${SHA}  ${TMP}/opa" | sha256sum -c -
    install -m 0755 "$TMP/opa" "$DEST/opa"
    ;;
  *) echo "herramienta desconocida: $TOOL" >&2; exit 2 ;;
esac
echo "Instalado: $DEST/$TOOL"
