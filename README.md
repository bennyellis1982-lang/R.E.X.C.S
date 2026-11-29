# R.E.X.C.S
RexCore is the foundational core of the REX system, defining integrity, core state, protection boundaries, and continuity logic. It is intentionally minimal and security first, serving as a stable backbone on which higher order services, agents, and frameworks are built, extended, and governed without compromising system identity.

## Recon Utility
`rexc_recon.py` provides deterministic, read-only recon with SHA-256 logging,
portable baselines, drift and missing-file detection, path/content filtering,
and JSONL/CSV/summary outputs. Symlinks are skipped unless explicitly enabled.

### Usage
```bash
python3 rexc_recon.py / --pattern "\\.log$" --output recon_log.jsonl
```

Optional content matching:
```bash
python3 rexc_recon.py /var --pattern "\\.conf$" --content "password" --max-size-mb 10
```

Create a baseline, then fail with exit code `2` if later recon finds drift:
```bash
python3 rexc_recon.py /path/to/evidence \
  --output-dir /secure/recon --baseline /secure/recon/baseline.json \
  --update-baseline
python3 rexc_recon.py /path/to/evidence \
  --output-dir /secure/recon --baseline /secure/recon/baseline.json \
  --fail-on-drift
```

### Output
The JSONL log contains one record per file with relative path, size, UTC mtime,
SHA-256, baseline status, anomaly flags, content-match status, and read errors.
The scanner also writes CSV and summary JSON files. Baseline updates are explicit
and atomically written; source files are never modified.

Report paths must be new and distinct from each other and from the baseline;
existing outputs are rejected before writing. Choose a new `--output` filename
for each run. `missing_since_baseline` only lists in-scope paths confirmed absent.
Filtered, oversized, unreadable and otherwise unassessed baseline entries appear
in `unassessed_baseline` and keep their prior hashes during `--update-baseline`.
Those retained hashes are historical values, not fresh integrity checks.

## BREX Terminal Scaffold
`brex_terminal.py` provides a forensic-first activation scaffold with immutable logging, role-based permissions, and consensus-gated governance controls.

### Usage
```bash
python3 brex_terminal.py
```

In a Python session:
```python
import brex_terminal as bt
print(bt.echo_state())
```

## BWC/DVD Batch Manifest Utility
`tools/bwc_dvd_batcher.py` scans a body-worn camera (BWC) or DVD evidence folder and greedily groups files into deterministic size-bounded batches for downstream processing, transcription, review, and forensic automation.

### Usage
```bash
python3 tools/bwc_dvd_batcher.py /path/to/bwc_dvd --target-gb 3.5
```

Include all file types in mixed evidence dumps:
```bash
python3 tools/bwc_dvd_batcher.py /path/to/evidence_dump --target-gb 3.5 --include-all-files
```

Write JSON and CSV manifests:
```bash
python3 tools/bwc_dvd_batcher.py /path/to/bwc_dvd \
  --target-gb 3.5 \
  --json-out batches.json \
  --csv-out batches.csv
```

Notes:
- Default mode includes common forensic video formats only.
- `--include-all-files` includes every regular file recursively.
- Files are sorted deterministically by relative path before batching.
- Oversized single files are safely placed into their own batch.
- Source evidence files are never modified.

## REX Master Brain Blueprint
`docs/REX_MASTER_BRAIN.md` defines the owner-engine blueprint for the self-updating master brain layer: living file indexes, placement alerts, connector governance without plaintext secrets, vault locking, SHA-256 chain-of-custody records, security reporting, court-ready exports, fax/audio/podcast output, and cloud/local continuity for older Windows and macOS machines.

## REX Master Vault 333 Inventory Utility
`tools/rex_master_vault_333.py` also records intake/automation review flags and a
brain-state snapshot for the current invocation. The snapshot does not start a
watcher or establish continuous monitoring; action-log entries are plain JSONL.
`tools/rex_master_vault_333.py` creates a safe review vault for REX-related files. It inventories matching files, copies them into the Master Vault 333 folder template, tags empty/generated ghost candidates, writes SHA-256 manifests, creates deletion-review receipts, and can optionally package the staged vault into a zip archive. The tool never deletes source files.

Example local scan:
```bash
python3 tools/rex_master_vault_333.py ~/Desktop ~/Downloads --vault-root /Volumes/OneTouch/REX_MASTER_VAULT_333 --include-all-web --zip
```

Example dry run for the current repository:
```bash
python3 tools/rex_master_vault_333.py . --vault-root /tmp/REX_MASTER_VAULT_333 --dry-run
```


Hydrate the vault structure before scanning files:
```bash
python3 tools/rex_master_vault_333.py --vault-root /Volumes/OneTouch/REX_MASTER_VAULT_333 --hydrate-only
```

## REXFORT BLACK

`tools/rexfort_black.py` activates a fail-closed local preservation profile
around the court-safe Cross Key record. It preserves only the `three_and_six`
reference marker, rejects challenge-answer fields, requires corroboration before
fact elevation, writes an atomic `0600` activation packet, and supports SHA-256
verification. Source paths are stored relative to the packet for portable
offline bundles, and `verify --source` can locate a separately stored source.
The SHA-256 digest detects changes but does not authenticate an author or replace
a digital signature. The profile does not claim to encrypt or unlock an external
vault.

The repository profile is activated in
`docs/records/REXFORT_BLACK_ACTIVATION.json`; its source statement is preserved
separately in `docs/records/REXFORT_BLACK_CROSS_KEY.json`. The activation is
deliberately scoped to repository policy and does not represent control over an
unconnected local or cloud vault.

```bash
python3 tools/rexfort_black.py activate \
  --source docs/records/REXFORT_BLACK_CROSS_KEY.json \
  --output /secure/offline/vault/rexfort_black_activation.json
python3 tools/rexfort_black.py verify \
  /secure/offline/vault/rexfort_black_activation.json
```
