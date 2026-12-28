
#!/usr/bin/env bash
# Ubuntu AI Workstation Phase 1 setup script.
# Sets up isolated uv venvs, standalone OPA config, systemd --user units,
# and verifies zero-GPU / MemoryMax=2G guardrails.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AI_GOV_CONFIG_DIR="${HOME}/.config/ai-gov"
AI_GOV_DATA_DIR="${AI_GOV_DATA_DIR:-${HOME}/.local/share/ai-gov}"
SYSTEMD_USER_DIR="${HOME}/.config/systemd/user"
VENV_ADK="${HOME}/.venvs/adk-core"
VENV_LITELLM="${HOME}/.venvs/litellm-proxy"
VENV_NEMO="${HOME}/.venvs/nemo-guardrails"
ENABLE_WAVE1="${1:-}"

echo "[1/8] Checking prerequisites (uv, opa, python3.14)..."
if ! command -v uv >/dev/null 2>&1; then
  echo "Installing uv..."
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="${HOME}/.local/bin:${PATH}"
fi

if [ ! -x /usr/local/bin/opa ]; then
  echo "ERROR: /usr/local/bin/opa not found. Install the standalone OPA Go binary first." >&2
  exit 1
fi

echo "[2/8] Creating config and data directories..."
mkdir -p "${AI_GOV_CONFIG_DIR}/policies" "${AI_GOV_DATA_DIR}/keys" "${AI_GOV_DATA_DIR}/reports" "${SYSTEMD_USER_DIR}"
chmod 700 "${AI_GOV_DATA_DIR}/keys"

cp -r "${REPO_ROOT}/policies/." "${AI_GOV_CONFIG_DIR}/policies/"
cp "${REPO_ROOT}/config/litellm_config.yaml" "${AI_GOV_CONFIG_DIR}/litellm_config.yaml"
cp "${REPO_ROOT}/deploy/openshell/policy.yaml" "${AI_GOV_CONFIG_DIR}/openshell_policy.yaml"

echo "[3/8] Creating isolated uv virtual environments..."
uv tool install "google-agents-cli~=1.19.0"

uv venv --python 3.14 "${VENV_ADK}"
uv pip install --python "${VENV_ADK}/bin/python" -e "${REPO_ROOT}[dev]"

uv venv --python 3.12 "${VENV_LITELLM}"
uv pip install --python "${VENV_LITELLM}/bin/python" "litellm[proxy]"
SCHEMA_PATH="$("${VENV_LITELLM}/bin/python" -c "import litellm, pathlib; print(pathlib.Path(litellm.__file__).parent / 'proxy' / 'schema.prisma')")"
"${VENV_LITELLM}/bin/prisma" generate --schema "${SCHEMA_PATH}"

if [ "${ENABLE_WAVE1}" = "--wave1" ]; then
  echo "[3b/7] Installing Phase 2 Wave 1 NeMo Guardrails sidecar (CPU-only)..."
  mkdir -p "${AI_GOV_CONFIG_DIR}/nemo"
  cp -r "${REPO_ROOT}/config/nemo/." "${AI_GOV_CONFIG_DIR}/nemo/"
  uv venv --python 3.12 "${VENV_NEMO}"
  uv pip install --python "${VENV_NEMO}/bin/python" "nemoguardrails"
  if [ ! -f "${AI_GOV_CONFIG_DIR}/nemo.env" ]; then
    cat > "${AI_GOV_CONFIG_DIR}/nemo.env" <<EOF
LITELLM_VIRTUAL_KEY=sk-virtual-REPLACE_ME
EOF
    chmod 600 "${AI_GOV_CONFIG_DIR}/nemo.env"
  fi
fi

echo "[4/7] Creating default env files (if missing)..."

echo "[4/8] Detecting BlueField-4 Sentry DPU (auto-detect; --enable-sentry forces on)..."
BLUEFIELD4_DETECTED=false

detect_bluefield4() {
  # Mirrors app/sandbox.py detection: BF-4 SoC PCI IDs (vendor 0x15b3, device
  # a2e*), BF-4 board-name markers in sysfs uevents, or a host-side rshim.
  # Standard GPU workstations (plain ConnectX NICs) never match.
  if [ -e /dev/rshim0 ]; then return 0; fi
  if command -v lspci >/dev/null 2>&1 && lspci -nn 2>/dev/null | grep -qiE '15b3:a2e[0-9a-f]{2}'; then
    return 0
  fi
  if grep -rqiE 'bluefield[-_ ]*4|bf[-_ ]*4|bf4' /sys/bus/pci/devices/*/uevent 2>/dev/null; then
    return 0
  fi
  return 1
}

if detect_bluefield4; then
  BLUEFIELD4_DETECTED=true
  echo "  BlueField-4 DPU detected."
else
  echo "  No BlueField-4 DPU detected (standard GPU workstation)."
fi

FORCE_SENTRY=false
for arg in "$@"; do
  case "${arg}" in
    --enable-sentry) FORCE_SENTRY=true ;;
    *) echo "setup_ubuntu: ignoring unknown argument: ${arg}" >&2 ;;
  esac
done

ENABLE_SENTRY_DPU="false"
if [ "${BLUEFIELD4_DETECTED}" = "true" ] || [ "${FORCE_SENTRY}" = "true" ]; then
  ENABLE_SENTRY_DPU="auto"
fi
echo "  ENABLE_SENTRY_DPU=${ENABLE_SENTRY_DPU} (true=forced on, false=off, auto=BF-4-gated)"

echo "[5/8] Creating default env files (if missing)..."

if [ ! -f "${AI_GOV_CONFIG_DIR}/litellm.env" ]; then
  cat > "${AI_GOV_CONFIG_DIR}/litellm.env" <<EOF
LLAMA_SERVER_API_KEY=local-no-auth
GEMINI_API_KEY=REPLACE_ME
LITELLM_MASTER_KEY=sk-master-REPLACE_ME
LITELLM_DATABASE_URL=sqlite:///${AI_GOV_DATA_DIR}/litellm.db
EOF
  chmod 600 "${AI_GOV_CONFIG_DIR}/litellm.env"
fi

if [ ! -f "${AI_GOV_CONFIG_DIR}/adk.env" ]; then
  cat > "${AI_GOV_CONFIG_DIR}/adk.env" <<EOF
AI_GOV_DATA_DIR=${AI_GOV_DATA_DIR}
LITELLM_BASE_URL=http://127.0.0.1:4000
LITELLM_VIRTUAL_KEY=sk-virtual-REPLACE_ME
OPA_URL=http://127.0.0.1:8181
OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://127.0.0.1:4318/v1/traces
OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=NO_CONTENT
ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false
ADK_EXPERIMENTAL_TELEMETRY_FEATURES=token_usage,workflow
ENABLE_NEMO_GUARDRAILS=$([ "${ENABLE_WAVE1}" = "--wave1" ] && echo true || echo false)
ENABLE_HEADROOM=$([ "${ENABLE_WAVE1}" = "--wave1" ] && echo true || echo false)
ENABLE_CONTEXT_MODE=$([ "${ENABLE_WAVE1}" = "--wave1" ] && echo true || echo false)
NEMO_BASE_URL=http://127.0.0.1:8081
ENABLE_SENTRY_DPU=${ENABLE_SENTRY_DPU}
OPENSHELL_POLICY_PATH=${AI_GOV_CONFIG_DIR}/openshell_policy.yaml

EOF
  chmod 600 "${AI_GOV_CONFIG_DIR}/adk.env"
fi

echo "[6/8] Installing systemd --user units and enabling linger..."
cp "${REPO_ROOT}/deploy/systemd/ai-gov-opa.service" "${SYSTEMD_USER_DIR}/"
cp "${REPO_ROOT}/deploy/systemd/ai-gov-litellm.service" "${SYSTEMD_USER_DIR}/"
cp "${REPO_ROOT}/deploy/systemd/ai-gov-adk.service" "${SYSTEMD_USER_DIR}/"
loginctl enable-linger "${USER}" || echo "WARNING: loginctl enable-linger failed; run with sudo if needed."
systemctl --user daemon-reload
systemctl --user enable --now ai-gov-opa.service ai-gov-litellm.service ai-gov-adk.service
if [ "${ENABLE_WAVE1}" = "--wave1" ]; then
  cp "${REPO_ROOT}/deploy/systemd/ai-gov-nemo.service" "${SYSTEMD_USER_DIR}/"
  systemctl --user daemon-reload
  systemctl --user enable --now ai-gov-nemo.service
fi

if [ "${ENABLE_SENTRY_DPU}" != "false" ]; then
  echo "  BlueField-4 Sentry DPU hooks (${ENABLE_SENTRY_DPU}):"
  if [ -e /dev/rshim0 ]; then
    echo "    /dev/rshim0 present — host<->DPU management channel available."
    if command -v doca_telemetry_raw_send_sample >/dev/null 2>&1; then
      echo "    DOCA telemetry sample tooling found; forwarding sandbox telemetry out-of-band."
    else
      echo "    NOTE: DOCA runtime tools not installed on host; Sentry runs inert until DOCA is provisioned."
    fi
    echo "    Ensure 'doca-telemetry-forwarder' is running on the BlueField-4 ARM side (quarantine_timeout=300s)."
  else
    echo "    --enable-sentry passed without BF-4 hardware: ENABLE_SENTRY_DPU=${ENABLE_SENTRY_DPU} will report SENTRY_ENABLED_WITHOUT_HARDWARE (degraded) at runtime."
  fi
fi

echo "[7/8] Checking OPA policy syntax..."
/usr/local/bin/opa check "${AI_GOV_CONFIG_DIR}/policies"

echo "[7/7] Verifying workstation resource guardrails (MemoryMax=2G & 0 MiB VRAM)..."
UNITS="ai-gov-opa.service ai-gov-litellm.service ai-gov-adk.service"
if [ "${ENABLE_WAVE1}" = "--wave1" ]; then
  UNITS="${UNITS} ai-gov-nemo.service"
fi
for unit in ${UNITS}; do

echo "[8/8] Verifying workstation resource guardrails (MemoryMax=2G & 0 MiB VRAM)..."
for unit in ai-gov-opa.service ai-gov-litellm.service ai-gov-adk.service; do

  mem_max="$(systemctl --user show "${unit}" -p MemoryMax --value)"
  echo "  ${unit}: MemoryMax=${mem_max} (expected 2147483648)"
done

if command -v nvidia-smi >/dev/null 2>&1; then
  echo "Active GPU compute processes (confirm adk-core, litellm-proxy, and opa do NOT appear or report 0 MiB):"
  nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv
fi

echo "Done. Update REPLACE_ME secrets in ${AI_GOV_CONFIG_DIR}/*.env before production traffic."
