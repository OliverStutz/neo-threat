# Commands

Complete CLI reference for `python main.py`.

## Synopsis

```
python main.py --target PATH [--run-id ID] [--max-step N]
               [--max-concurrent N] [--external-docs PATH ...]
               [--artifacts-dir PATH] [-v]
python main.py --list-runs [--artifacts-dir PATH]
```

## Flags

| Flag | Type | Default | Description |
|---|---|---|---|
| `--target PATH` | path | — | Repository to analyze. Required unless `--list-runs`. Must be an existing directory. |
| `--run-id ID` | str | auto | Resume an existing run. If omitted, a 12-char hex ID is generated and printed before the run starts. |
| `--max-step N` | int 1–7 | — | Halt cleanly after step N's artifact is written. Resume by re-running without `--max-step` (or with a higher one). |
| `--max-concurrent N` | int | 5 | Maximum simultaneous agent calls. Process-wide semaphore across every fan-out step. |
| `--external-docs PATH` | path | — | Extra documentation path outside `--target` (a directory walked recursively, or a single file). Repeat the flag to pass multiple paths. Documents are added to step 2a's inventory alongside what's found inside the target. |
| `--artifacts-dir PATH` | path | `.artifacts` | Where run directories live. One subdirectory per `run_id`. |
| `-v`, `--verbose` | flag | off | DEBUG logging — per-agent invocations, tool calls, full prompts and responses on stderr. INFO is the default. |
| `--list-runs` | flag | — | Print the run table (ID, target, status) and exit. Does not need `--target`. |

## Recipes

### First run

```bash
python main.py --target ./my-project
```

Generates a `run_id`, prints it, runs all seven steps, writes `report.json`.

### Step-by-step inspection

```bash
python main.py --target ./my-project --max-step 3
# inspect .artifacts/{run_id}/architecture.json
python main.py --target ./my-project --run-id {run_id} --max-step 5
# inspect sweeps/* and threat_candidates.json
python main.py --target ./my-project --run-id {run_id}
# finishes through step 7
```

Each invocation resumes from the first missing artifact; completed steps are never re-run.

### Resume after crash, quota exhaustion, or Ctrl-C

```bash
python main.py --target ./my-project --run-id {run_id}
```

Disk artifacts are the only state. Whatever completed before the interruption stays; the next run picks up from the first incomplete step. For step 6, partial enrichment is durable — a threat with `completed_substeps == ["6a","6b"]` resumes at 6c.

### Re-run a single step

Delete its artifact and resume:

```bash
rm .artifacts/{run_id}/threat_candidates.json
python main.py --target ./my-project --run-id {run_id}
```

For fan-out steps, delete one child to re-run only that child:

```bash
rm .artifacts/{run_id}/components/api_service.json
python main.py --target ./my-project --run-id {run_id}
```

### External docs

Point the doc-extraction pipeline at documentation that lives outside the repo (e.g. a Confluence export, a separate design-docs directory). Repeat the flag for multiple paths:

```bash
python main.py --target ./my-project \
               --external-docs ../design-docs \
               --external-docs ../api-specs/openapi.yaml
```

Each path may be a directory (walked recursively) or a single file. Missing paths are skipped with a warning. The values are recorded in `run_metadata.external_doc_paths` for audit.

### Tune concurrency

```bash
python main.py --target ./my-project --max-concurrent 3
```

Lower for tighter rate limits or smaller models; higher when quota allows and the bottleneck is wall-clock.

### List runs

```bash
python main.py --list-runs
```

Prints `Run ID | Target | Status` where status is `running`, `failed`, `complete`, or `partial` (derived from `run_metadata.json` and the presence of `report.json`).

### Verbose logging

```bash
python main.py --target ./my-project -v
```

DEBUG output includes prompt and response text. **DEBUG logs may contain credentials from the scanned repo** — treat log files as equally sensitive as `.artifacts/{run_id}/`.

## Environment

| Variable | Purpose |
|---|---|
| `CLAUDE_CODE_OAUTH_TOKEN` | Agent SDK auth via Pro/Max subscription. Set with `claude setup-token`. |
| `ANTHROPIC_API_KEY` | Production API key, pay-per-token. |
| `THREAT_ANALYZER_BACKEND` | Set to `mock` to use the in-process mock backend (tests, CI dry runs). Default is the Claude Agent SDK. |

The Agent SDK picks up whichever auth credential is present — no code changes between local and production.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Pipeline completed (or halted cleanly at `--max-step`). |
| 1 | Fatal error. Inspect stderr; resume with the same `run_id` after fixing. |
| 130 | `KeyboardInterrupt` (Ctrl-C). All completed artifacts remain; resume normally. |

## Artifact layout

All output for one run lives under `.artifacts/{run_id}/`:

```
run_metadata.json        Run-level metadata (orchestrator-managed)
repo_tree.json           Pre-step file listing
repo_inventory.json      Step 1a — discovered components
components/{id}.json     Step 1b — one per component
code_arch.json           Step 1 — synthesized code architecture
doc_inventory.json       Step 2a — enumerated documents
doc_index/{id}.json      Step 2b — one per relevant document
doc_arch.json            Step 2 — doc-side architecture
evidence_manifest.json   Step 2 — documentation quality summary
architecture.json        Step 3 — reconciled architecture
trust_boundaries.json    Step 4
sweeps/{id}.json         Step 5a — one per perspective
threat_candidates.json   Step 5 — consolidated, deduplicated
threats/{id}.json        Step 6 — one per threat (enriched 6a→6e)
report.json              Step 7 — final report
```

Every file is a JSON-serialized Pydantic model. Editing one by hand and re-running will fail validation on read — that is the intended behavior. Delete the artifact instead.
