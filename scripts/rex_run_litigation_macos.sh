#!/bin/bash
set -euo pipefail

SERVICE_NAME="REXCS333_OPENAI_API_KEY"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENV_PYTHON="$REPO_ROOT/.venv/bin/python"
OUTPUT_ROOT="$HOME/MASTER_VAULT_333/09_SOLICITOR_AND_COURT_BUNDLES/REX_BARRISTER_OUTPUT"
MODEL="${REX_OPENAI_MODEL:-gpt-6.2-sol}"

if [[ ! -x "$VENV_PYTHON" ]]; then
  echo "REX is not installed yet. Run: bash $REPO_ROOT/scripts/rex_setup_macos.sh"
  exit 2
fi

if ! KEY_VALUE="$(security find-generic-password -a "$USER" -s "$SERVICE_NAME" -w 2>/dev/null)"; then
  echo "The REX OpenAI key is not in macOS Keychain. Run the setup script first."
  exit 2
fi
export OPENAI_API_KEY="$KEY_VALUE"
unset KEY_VALUE
export REX_OPENAI_MODEL="$MODEL"

SOURCES=()
if [[ $# -gt 0 ]]; then
  for supplied in "$@"; do
    SOURCES+=("$supplied")
  done
else
  FILE_LIST="$(osascript <<'APPLESCRIPT'
set chosenFiles to choose file with prompt "Select legal text records for REX" with multiple selections allowed
set resultText to ""
repeat with chosenFile in chosenFiles
  set resultText to resultText & POSIX path of chosenFile & linefeed
end repeat
return resultText
APPLESCRIPT
)"
  while IFS= read -r selected; do
    if [[ -n "$selected" ]]; then
      SOURCES+=("$selected")
    fi
  done <<< "$FILE_LIST"
fi

if [[ ${#SOURCES[@]} -eq 0 ]]; then
  echo "No source files were selected. Nothing was transmitted."
  exit 0
fi

printf "Matter name [Current litigation matter]: "
IFS= read -r MATTER
MATTER="${MATTER:-Current litigation matter}"

cat <<'NOTICE'

REX will send the text of only the selected files to the OpenAI API for this run.
Original files will not be changed. A local SHA-256 source manifest, AI derivative,
and API audit record will be written under MASTER_VAULT_333.

Type AUTHORISE to continue. Any other entry cancels the run.
NOTICE
printf "> "
IFS= read -r APPROVAL
if [[ "$APPROVAL" != "AUTHORISE" ]]; then
  echo "Cancelled. Nothing was transmitted."
  exit 0
fi

COMMAND=(
  "$VENV_PYTHON"
  "$REPO_ROOT/rex_litigation.py"
  --matter "$MATTER"
  --authorise-sensitive
  --model "$MODEL"
  --output-root "$OUTPUT_ROOT"
)
for source_path in "${SOURCES[@]}"; do
  COMMAND+=(--source "$source_path")
done

"${COMMAND[@]}"
unset OPENAI_API_KEY
open "$OUTPUT_ROOT" 2>/dev/null || true
