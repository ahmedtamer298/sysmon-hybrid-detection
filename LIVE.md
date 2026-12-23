# Sysmon V4 live collection

Use Python 3.11 or 3.12 on the Windows VM where Sysmon is running. Open PowerShell in the folder containing run_v4.py. Use an account with read access to Microsoft-Windows-Sysmon/Operational.

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -m unittest discover -s tests
    .\.venv\Scripts\python.exe run_live.py

The first run saves the newest available event and polls every two seconds. Use --oldest on the first run only to include all retained history. Run one collector per database. Live data stays in data/sysmon_live_v4.db. Keep the database private as raw events may contain sensitive command lines. Monitor disk space as this prototype has no automatic pruning.

## VM smoke test

1. Open Notepad and close it. Wait a few seconds. Look for New and Checkpoint in the console.
2. Stop with Ctrl+C. Run the command below. The first two numbers should match. Save the third number.
3. Open Notepad again while collection is stopped. Restart run_live.py with the same database. Check that the checkpoint advances and both counts still match. Compare record IDs with the Sysmon Operational channel in Event Viewer.

    .\.venv\Scripts\python.exe run_live.py --status

The latest committed event acts as the checkpoint. A failed batch rolls back together. On a missing or changed checkpoint, check whether the log was cleared or overwritten. Preserve the old database and investigate the gap. To start a separate history use run_live.py --db data/live_new.db --oldest. Overwritten events cannot be recovered from the current channel.

For an existing V4 checkout copy run_live.py, tests/test_live.py and LIVE.md. Add the pywin32 line from requirements.txt to your existing requirements. Keep your local configuration and data.
