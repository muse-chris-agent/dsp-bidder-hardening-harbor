# License and Provenance Statement

## Task Identification

| Field | Value |
| --- | --- |
| Task ID | `dsp_bidder_hardening_harbor` |
| Order ID | `17213` |
| Track / Category | `B4 / Programmatic Ad-Tech Security Hardening & Compliance (Expert)` |
| Repository | `dsp_bidder_hardening_harbor` |
| Delivery Date (UTC) | `2026-12-26` |
| Contributor | `ChrisAgentSolver` |

## Originality and Provenance

All task specifications, starting workspace scaffolds, reference solutions, verifiers, negative controls, mutation specs, milestone graphs, synthetic RTB datasets (`seed=721308`), and audit scripts in this repository were authored clean-room by the contributor specifically for this task delivery.

This delivery was not created by stripping implementations from an existing third-party repository or re-packaging confidential employer, client, or proprietary source code. All agency names, deals, synthetic emails (`@synth.admock.invalid`), synthetic device identifiers (`dev-721308-*`), synthetic API tokens, IMDS canary payloads (`SYNTHETIC-IMDS-CANARY-721308`), and RTB auction records are 100% synthetic and generated deterministically from `seed=721308`.

## License Grant and AI Training / Evaluation Rights

All original materials in this repository are licensed under the MIT License (full text below).

In addition to the permissions in the MIT License, the contributor grants the commissioning party, the platform, and their designated licensees a perpetual, irrevocable, worldwide, non-exclusive, royalty-free, transferable, and sublicensable license to use, copy, store, distribute, publicly display, modify, adapt, translate, reformat, and create derivative works from all original materials in this repository for:

- Training, pre-training, post-training, fine-tuning, reinforcement learning, and distillation of artificial intelligence and machine learning models.
- Automated and human benchmark evaluation, scoring, calibration, and safety or anti-cheat auditing.
- Redaction, re-packaging, synthetic augmentation, and incorporation into internal or commercial benchmark datasets.

## Data Hygiene and Compliance Attestation

Before delivery, the repository was scanned with automated license, secret, and PII checks (`audit/compliance_scan.txt`). The contributor attests that this repository contains:

- No real production data, customer records, live DSP buyer data, or internal corporate logs.
- No live credentials, API tokens, cloud access keys, GitHub personal access tokens, or private cryptographic keys.
- No real personal identifying information (including real phone numbers, national ID numbers, physical addresses, or private emails).
- No unauthorized third-party proprietary code, paid assets without redistribution rights, or strong copyleft dependencies (GPL, AGPL, SSPL, or unknown copyleft).

## Third-Party Dependencies and Assets

All pinned runtime and test dependencies are pre-baked offline inside the Docker build stage (`/vendor/wheels`) via `requirements.lock` and documented below. See `audit/spdx_inventory.json` for the machine-readable inventory.

| Component | Version | Ecosystem | SPDX License | Source URL | Usage Scope |
| --- | --- | --- | --- | --- | --- |
| `python:3.12-slim` | `3.12` | `container` | `PSF-2.0` | `https://hub.docker.com/_/python` | Runtime base image |
| `postgres:16-alpine` | `16` | `container` | `PostgreSQL` | `https://hub.docker.com/_/postgres` | Local offline database |
| `fastapi` | `0.115.6` | `python` | `MIT` | `https://pypi.org/project/fastapi/0.115.6/` | HTTP API layer |
| `uvicorn` | `0.32.1` | `python` | `BSD-3-Clause` | `https://pypi.org/project/uvicorn/0.32.1/` | ASGI server |
| `pydantic` | `2.10.3` | `python` | `MIT` | `https://pypi.org/project/pydantic/2.10.3/` | Request validation |
| `sqlalchemy` | `2.0.36` | `python` | `MIT` | `https://pypi.org/project/SQLAlchemy/2.0.36/` | Parameterized DB queries |
| `psycopg` | `3.2.3` | `python` | `LGPL-3.0-only` | `https://pypi.org/project/psycopg/3.2.3/` | Pure-Python PostgreSQL driver (unmodified library) |
| `pyyaml` | `6.0.2` | `python` | `MIT` | `https://pypi.org/project/PyYAML/6.0.2/` | Harbor metadata parsing |
| `pytest` | `8.3.4` | `python` | `MIT` | `https://pypi.org/project/pytest/8.3.4/` | Grading and anti-cheat test runner |
| `mutmut` | `3.2.3` | `python` | `BSD-3-Clause` | `https://pypi.org/project/mutmut/3.2.3/` | Mutation audit tooling |
| `ruff` | `0.8.4` | `python` | `MIT` | `https://pypi.org/project/ruff/0.8.4/` | Static lint gate |

## Verification Artifacts

- `audit/compliance_scan.txt`: automated license policy, secret regex, and PII scan summary (0 hits).
- `audit/spdx_inventory.json`: structured SPDX dependency inventory.
- `audit/SHA256SUMS`: deterministic SHA-256 integrity manifest covering repository files.
- `audit/repro_result.json`: deterministic `seed=721308` fixture SHA-256 verification.
- `audit/nop_result.txt`, `audit/oracle_result.txt`, `audit/negative_controls.txt`: baseline failure, reference pass, and 3 cheat rejection logs.
- `audit/mutation_report.json`: targeted security/compliance mutation suite report (`>=20` mutants, `>=90%` kill rate).
- `audit/model_trial_log.jsonl` and `audit/anti_cheat_audit.md`: isolated headless model trial telemetry and anti-cheat audit report.
- `milestones/DAG.json`, `checkpoints/m1..m4/`, and `milestones/trace.jsonl`: milestone dependency graph, replayable checkpoints, and execution trace.

## MIT License

Copyright (c) 2026 ChrisAgentSolver

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
