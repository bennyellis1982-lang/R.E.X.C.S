# REX Litigation Mode 333

REX Litigation Mode is a local, source-grounded workflow for preparing solicitor-review material from user-selected text records. It does not replace a lawyer and does not determine guilt, innocence, warrant status, admissibility, or a court outcome.

## Safety model

- The OpenAI API key is stored in macOS Keychain, not in the repository or a `.env` file.
- The backend uses the OpenAI Responses API with `store=False`.
- Legal material is classified as `sensitive` and is blocked unless the user explicitly types `AUTHORISE` for that run.
- Only files selected for the current run are read.
- Original source files are not modified.
- Each source is hashed with SHA-256 before analysis.
- Absolute local paths stay in the local source manifest; the remote payload receives the original filename, hash, size, encoding, and text content.
- Each output is labelled as an AI-generated derivative for solicitor review.

## Supported source types

`.txt`, `.md`, `.csv`, `.json`, `.jsonl`, `.log`, `.html`, `.htm`, and `.xml`.

PDF, Word, image, audio, and video evidence must first be preserved and converted through a separate controlled extraction workflow. Do not rename a binary file to bypass this control.

## First setup on macOS

From the repository folder:

```bash
bash scripts/rex_setup_macos.sh
```

The setup script creates a local Python virtual environment, installs requirements, stores the API key in Keychain, runs a synthetic test, and creates `REX Litigation 333.command` on the Desktop. The synthetic test does not send legal evidence.

## Run litigation mode

```bash
bash scripts/rex_run_litigation_macos.sh
```

A Finder picker will open. Select only the records intended for that run. REX will show a transmission notice and require the exact word `AUTHORISE` before sending text.

Files can also be supplied directly:

```bash
bash scripts/rex_run_litigation_macos.sh \
  "/path/to/chronology.md" \
  "/path/to/source_register.csv"
```

## Output

Outputs are written under:

```text
~/MASTER_VAULT_333/
  09_SOLICITOR_AND_COURT_BUNDLES/
    REX_BARRISTER_OUTPUT/
      <matter>/
        <run-id>/
          REX_SOURCE_MANIFEST.json
          REX_LITIGATION_OUTPUT.md
          REX_LITIGATION_AUDIT.json
```

The output directory and files use owner-only permissions where supported.

## Dry run

A dry run creates the source manifest but does not call OpenAI:

```bash
.venv/bin/python rex_litigation.py \
  --source "/path/to/source.txt" \
  --matter "Matter name" \
  --authorise-sensitive \
  --dry-run
```

`--authorise-sensitive` is still required to prove the user deliberately selected the sensitive workflow, but `--dry-run` records that nothing was transmitted.

## Model and cost control

The default model is `gpt-6.2-sol`. Override it for one session with:

```bash
export REX_OPENAI_MODEL="another-supported-model"
```

Default run limits are 250,000 bytes per file and 750,000 bytes total to control cost and reduce accidental over-sharing. Split larger evidence sets into source-labelled batches rather than raising limits without review.

## Key rotation

To replace the key, run `scripts/rex_setup_macos.sh` again. It updates the existing Keychain entry. Revoke the old key in the OpenAI Platform after the replacement passes the synthetic test.
