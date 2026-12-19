# Network Intelligence Operations Console

This is an optional local presentation and review interface. It invokes the existing C/C++ executables and Python analysis scripts and reads their real reports. It does not replace the core implementations.

## Start on Windows

From the repository root, using the existing configured CMake / MSYS2 environment:

```powershell
& .\.venv-win\Scripts\python.exe -m pip install -r .\dashboard\requirements.txt
& .\dashboard\run_dashboard.ps1
```

Open http://127.0.0.1:8501. Stop with Ctrl+C in the terminal. The launcher binds only to loopback. This console is intended for one trusted local operator; it is not a multi-user or production deployment.

## Review order

1. Overview: real saved report statistics and application/network charts.
2. PS1: select the independent C order-processing or C++ inventory-management application, click **Run application & investigate**, inspect execution records, Failure trace and Mock AI investigation. The original C demo is also selectable. The independent applications must be registered in CMake.
3. PS2: select `data/new_network_metrics.csv` if available or upload a compatible CSV, then click **Analyze network dataset**. Inspect the chart, anomalies, trend/recovery and investigation tabs. The C analyzer remains responsible for CSV validation.
4. PS3: choose `vulnerable_app` and `report_only`, click **Run assessment & preview**, inspect findings and patch preview. Explicitly approve the temporary-copy verification and click **Run approved verification**. Check final findings, source integrity and pipeline stages. Balanced/strict policies may block remediation; report-only is a demo policy, not production enforcement.
5. Reports: inspect or download the actual artifacts.

Existing output and security report files may be overwritten by the corresponding original pipelines. The UI shows file modification times and warns if a command fails. Missing reports are displayed as unavailable, not as zero. Rebuild targets manually after source changes; the dashboard builds missing executables automatically. The investigator is deterministic Mock AI, and security rescanning cannot establish that software is vulnerability-free.

## Implementation

`app.py`: Streamlit pages, Plotly visualizations, fixed argument-list subprocess calls and report retrieval.
`run_dashboard.ps1`: local Windows launcher with the repository's preferred Python environment.
`requirements.txt`: optional dashboard dependencies.

The console reads `output/` and `devsecops/reports/`; no external service or API key is required.
