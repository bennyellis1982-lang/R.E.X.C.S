#!/bin/bash
set -euo pipefail

SERVICE_NAME="REXCS333_OPENAI_API_KEY"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV_PYTHON="$REPO_ROOT/.venv/bin/python"
MODEL="${REX_OPENAI_MODEL:-gpt-6.2-sol}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "This setup script is for macOS."
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 is required before REX can be started."
  exit 2
fi

cd "$REPO_ROOT"
python3 -m venv .venv
"$VENV_PYTHON" -m pip install --upgrade pip
"$VENV_PYTHON" -m pip install -r requirements.txt

printf "Paste the OpenAI project API key. It will be hidden and stored in macOS Keychain: "
IFS= read -r -s REX_KEY
printf "\n"

if [[ -z "$REX_KEY" || ${#REX_KEY} -lt 20 || "$REX_KEY" == *[[:space:]]* ]]; then
  unset REX_KEY
  echo "The key was empty or malformed. Nothing was stored."
  exit 2
fi

security add-generic-password \
  -U \
  -a "$USER" \
  -s "$SERVICE_NAME" \
  -w "$REX_KEY" >/dev/null
unset REX_KEY

OUTPUT_ROOT="$HOME/MASTER_VAULT_333/09_SOLICITOR_AND_COURT_BUNDLES/REX_BARRISTER_OUTPUT"
mkdir -p "$OUTPUT_ROOT"
chmod 700 "$HOME/MASTER_VAULT_333" \
  "$HOME/MASTER_VAULT_333/09_SOLICITOR_AND_COURT_BUNDLES" \
  "$OUTPUT_ROOT" 2>/dev/null || true

export OPENAI_API_KEY="$(security find-generic-password -a "$USER" -s "$SERVICE_NAME" -w)"
export REX_OPENAI_MODEL="$MODEL"

if "$VENV_PYTHON" "$REPO_ROOT/rex_litigation.py" --smoke-test; then
  LAUNCHER="$HOME/Desktop/REX Litigation 333.command"
  cat > "$LAUNCHER" <<EOF
#!/bin/bash
cd "$REPO_ROOT"
exec /bin/bash "$REPO_ROOT/scripts/rex_run_litigation_macos.sh"
EOF
  chmod 700 "$LAUNCHER"

  echo
  echo "REX litigation setup is complete."
  echo "Double-click: $LAUNCHER"
  echo "Or run: bash $REPO_ROOT/scripts/rex_run_litigation_macos.sh"
else
  echo
  echo "The key is safely stored, but the synthetic API test failed."
  echo "Check project credits/billing, model access, and the selected API project."
  exit 2
fi

unset OPENAI_API_KEY
