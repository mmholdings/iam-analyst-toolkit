# Evidence Capture Checklist — IAM Analyst Toolkit

## Already committed (fully local, no tenant)
- `local-runs/pester-and-demo.txt` / `.png` — 19/19 Pester tests passing + the demo
  exercising all seven functions on sample data

## Nothing else needed
This repo is a self-contained, credential-free module. Its evidence is the test run
itself. To reproduce: `Invoke-Pester ./tests -Output Detailed` and `pwsh ./examples/demo.ps1`.
