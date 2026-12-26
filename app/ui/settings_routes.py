"""Settings and health page. Secrets are shown only as configured or not."""
import os

import requests
from fastapi import FastAPI, Form, Request
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.findings.store import Alert, JobRun, get_interval, set_interval
from app.notifications import slack

JOBS = {"sync": "Authelia sync and upload", "queries": "Query run"}


def add_settings_routes(app: FastAPI, engine, page, login_needed, check_csrf,
                        client_factory) -> None:

    def show(request, code=200, **values):
        env = os.environ.get
        config = [
            ("Authelia mode", "file"),
            ("Authelia config folder", env("AUTHELIA_CONFIG_DIR", "lab/authelia/config")),
            ("Authelia instance ID", env("AUTHELIA_INSTANCE_ID", "authelia-lab")),
            ("BloodHound URL", env("BLOODHOUND_URL", "http://localhost:8080")),
            ("BloodHound credentials", "configured" if env("BLOODHOUND_TOKEN_ID")
             and env("BLOODHOUND_TOKEN_KEY") else "not configured"),
            ("Slack webhook", "configured" if env("SLACK_WEBHOOK_URL") else "not configured"),
        ]
        with Session(engine) as s:
            s.execute(text("SELECT 1"))
            jobs = []
            for key, label in JOBS.items():
                runs = select(JobRun).where(JobRun.job == key).order_by(JobRun.id.desc())
                jobs.append((label, s.scalars(runs.limit(1)).first(),
                             s.scalars(runs.where(JobRun.ok.is_(True)).limit(1)).first()))
            alert = s.scalars(select(Alert).where(Alert.attempts > 0)
                              .order_by(Alert.finding_id.desc()).limit(1)).first()
            return page(request, "settings", code, config=config, jobs=jobs,
                        alert=alert, interval=get_interval(s), **values)

    @app.get("/settings")
    def settings(request: Request):
        login_needed(request)
        return show(request)

    @app.post("/settings/interval")
    def save_interval(request: Request, csrf: str = Form(""), minutes: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        if not (minutes.isdecimal() and 1 <= int(minutes) <= 1440):
            return show(request, 400, error="Interval must be 1 to 1440 minutes.")
        with Session(engine) as s:
            set_interval(s, int(minutes))
        print(f"audit: run interval set to {minutes} minutes", flush=True)
        return show(request, message="Interval saved.")

    @app.post("/settings/check-bloodhound")
    def check_bloodhound(request: Request, csrf: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        try:
            client_factory().cypher("MATCH (n:Authelia_User) RETURN n LIMIT 1")
        except (RuntimeError, ValueError, requests.RequestException) as exc:
            # only the error type: response text can reveal internals
            return show(request, 502, error=f"BloodHound check failed ({type(exc).__name__}).")
        return show(request, message="BloodHound connection works.")

    @app.post("/settings/test-slack")
    def test_slack(request: Request, csrf: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        url = os.environ.get("SLACK_WEBHOOK_URL")
        if not url:
            return show(request, 400, error="Slack webhook is not configured.")
        problem = slack.post(url, "Test alert from the Authelia monitor", tries=1)
        if problem:
            return show(request, 502, error=f"Slack test failed ({problem}).")
        return show(request, message="Slack test message sent.")
