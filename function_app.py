"""Azure Functions entry point: runs the NVD monitor on a timer."""
import logging
import os
from pathlib import Path

import azure.functions as func

from nvd_monitor.cli import main

app = func.FunctionApp()

CONFIG = os.environ.get("NVD_MONITOR_CONFIG") or str(Path(__file__).parent / "config.yaml")


# NCRONTAB (sec min hour day month weekday), UTC: top of every hour.
@app.timer_trigger(schedule="0 0 * * * *", arg_name="timer", run_on_startup=False,
                   use_monitor=True)
def nvd_monitor(timer: func.TimerRequest) -> None:
    if timer.past_due:
        logging.warning("Timer is past due; running now")
    code = main(["--config", CONFIG])
    if code != 0:
        # Fail the invocation so it shows as an error in Application Insights / alerts.
        raise RuntimeError(f"NVD monitor run failed with exit code {code}")
