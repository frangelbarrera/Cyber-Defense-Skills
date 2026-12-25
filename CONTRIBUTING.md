# Contributing to CYBER-DEFENSE-SKILLS

Thanks for helping improve defensible OT/ICS security tooling. Contributions must preserve the project's safety boundaries and keep claims tied to evidence.

## Safety and scope

- Keep assessments bound to explicitly declared simulation twins or operator-supplied offline evidence. Never target production OT or imply that a twin is an isolated environment.
- Do not add exploit payloads, malware, credential material, production intrusion procedures, arbitrary-shell bridges or model-generated executable actions.
- Treat the safety gate, network guard, kill switches, audit trail, simulation declaration and recovery checks as load-bearing controls. Do not weaken them to make a test pass.
- The Python socket guard is defense in depth, not a sandbox. Use externally enforced OS, container or VM isolation for lab work.
- Optional LLM features are off by default. Disclose outbound data transfer, minimize context and preserve the metadata-only transfer audit requirements.

## Evidence and knowledge changes

- Support factual claims with primary sources and record the exact product/model/version scope, dates and relevant source passage.
- Keep vendor and NVD assessments separate. Unknown or conflicting evidence remains explicitly unknown; do not infer vulnerability from a port, banner or product-family match.
- Keep knowledge declarative. Commands and tool metadata are not execution authority; runtime actions require reviewed, typed handlers.
- Every knowledge change requires independent review and must follow the [knowledge review process](docs/knowledge-review-process.md).

## Development and validation

```bash
git clone <REPO_URL>
cd CYBER-DEFENSE-SKILLS
python -m venv .venv
source .venv/bin/activate
PIP_CONSTRAINT=requirements-ci.txt python -m pip install -e '.[dev,mcp]'

python -m scripts.review_knowledge --format text
ruff check .
python -m mypy
python -m ui.cli safety-check --no-color
pytest -q

# CI-effective gate invocations (quality/mypy-baseline.txt,
# quality/coverage-baseline.txt):
python -m scripts.baseline_gate --baseline quality/mypy-baseline.txt \
  --pattern ': error:' --finding-exit-code 1 -- \
  python -m mypy --show-error-codes engine twin knowledge integrations ui scripts intel
coverage erase && rm -f .coverage .coverage.*
pytest --cov=engine --cov=twin --cov=knowledge --cov=integrations --cov=ui \
  --cov=scripts --cov=intel --cov-report=xml --cov-report=term-missing -q
python -m scripts.coverage_baseline --xml coverage.xml \
  --baseline quality/coverage-baseline.txt
```

La invocación directa `python -m mypy` puede terminar con errores debido a deuda tipada existente; eso no implica por sí solo una regresión introducida por el cambio. El control de regresión de CI es el `baseline_gate`, que compara los hallazgos de la invocación exacta del workflow con `quality/mypy-baseline.txt`. No se deben elevar ni regenerar los baselines para ocultar un fallo.

Run the checks relevant to the change before submitting it. CI workflows provide the repository's configured automated checks; report any check that could not be run rather than implying it passed.

When bumping a pinned action (for example `github/codeql-action` via Dependabot or by hand), update every step that uses it to the same full 40-hex commit SHA taken from the action's official release page, and keep the trailing `# vX.Y.Z` version comment in sync. The supply-chain test enforces the immutable-pin format and that all `codeql-action` steps in a workflow share one SHA (which catches partial bumps); whether the pinned version is the latest official release is a review concern, not a test constant.

See the [quality gates and local validation policy](docs/quality-gates.md) for the complete required gate set and failure-handling rules.

## Pull requests and commits

Use conventional commit prefixes such as `feat:`, `fix:`, `docs:`, `kb:` or `safety:`. A pull request should summarize the change, cite evidence for knowledge updates, list validation performed and disclose limitations or unresolved uncertainty. Never remove or weaken a test solely to obtain a green result.

## Reporting a security issue

Use the private reporting instructions in [SECURITY.md](SECURITY.md).
