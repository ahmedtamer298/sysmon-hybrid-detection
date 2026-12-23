"""Manage the existing V4 live collector on a Windows lab VM."""
import argparse
import ctypes
from pathlib import Path
import logging
from logging.handlers import RotatingFileHandler
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
LOG = ROOT / "data" / "collector.log"
COMMON = r"""
$ErrorActionPreference = 'Stop'
$name = 'Sysmon V4 Live Collector'
$tag = 'Local Sysmon V4 collector managed by auto_live.py'
$root = (Get-Location).Path
$python = Join-Path $root '.venv\Scripts\python.exe'
$task = Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $name }
if ($task -and ($task.Description -ne $tag -or $task.Actions.Execute -ne $python)) {
    throw 'Unrelated task with same name. No changes made.'
}
"""
INSTALL = r"""
if ($task) { throw 'Already installed. Use status or start.' }
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $me -LogonType S4U -RunLevel Highest
$action = New-ScheduledTaskAction -Execute $python -WorkingDirectory $root -Argument 'auto_live.py worker'
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
Register-ScheduledTask -TaskName $name -TaskPath '\' -Description $tag -Action $action -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
Write-Host "Installed for $me at Windows startup."
"""
START = r"""
if (Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" | Where-Object { $_.CommandLine -match 'run_live[.]py' -and $_.CommandLine -notmatch '--status' }) {
    throw 'Stop the manual run_live.py with Ctrl+C first.'
}
Start-ScheduledTask -TaskName $name -TaskPath '\'
Start-Sleep -Seconds 6
"""
STATUS = r"""
$t = Get-ScheduledTask -TaskName $name -TaskPath '\'
$info = Get-ScheduledTaskInfo -TaskName $name -TaskPath '\'
Write-Host 'Task:' $t.State 'Last result:' $info.LastTaskResult
if ($t.State -ne 'Running') { Write-Warning 'Collector is not running. Check data\collector.log and Task Scheduler.' }
"""
CHECK = "if (!$task) { throw 'Task is not installed.' }\n"
STOP = r"""
Stop-ScheduledTask -TaskName $name -TaskPath '\'
Write-Host 'Stopped for this session. Startup trigger remains enabled.'
"""
REMOVE = r"""
Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false
Write-Host 'Task removed. Database preserved.'
"""
ACTIONS = dict(install=INSTALL+START+STATUS, start=CHECK+START+STATUS,
               status=CHECK+STATUS, stop=CHECK+STOP, remove=CHECK+STOP+REMOVE)


def worker():
    LOG.parent.mkdir(exist_ok=True)
    handler = RotatingFileHandler(LOG, maxBytes=512000, backupCount=2, encoding="utf-8")
    logging.basicConfig(handlers=[handler], format="%(asctime)s %(message)s", level=logging.INFO)
    logging.info("Collector starting")
    import contextlib
    try:
        import run_live
        sys.argv = ["run_live.py"]
        with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink):
            run_live.main()
    except Exception:
        logging.exception("Collector failed")
        return 1
    return 0


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=[*ACTIONS, "worker"])
    action = cli.parse_args().action
    os.chdir(ROOT)
    if os.name != "nt":
        cli.error("Run inside your Windows VM.")
    if action == "worker":
        return worker()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        cli.error("Open Command Prompt as administrator.")
    if action == "install":
        if not (ROOT / "run_live.py").is_file():
            cli.error("Place auto_live.py beside run_live.py.")
        subprocess.run([str(ROOT / ".venv/Scripts/python.exe"), "-c",
                        "import win32evtlog, run_live"], check=True)
    shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command",
                             COMMON + ACTIONS[action]])
    if action in ("status", "start", "install"):
        if LOG.exists():
            print("Last log line:", (LOG.read_text(encoding="utf-8").splitlines() or [""])[-1])
        if (ROOT / "data/sysmon_live_v4.db").exists():
            subprocess.run([sys.executable, "run_live.py", "--status"])
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
