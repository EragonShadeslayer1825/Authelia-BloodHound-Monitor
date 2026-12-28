"""Settings and health page. Secrets are shown only as configured or not."""
import os

import requests
from fastapi import FastAPI, Form, Request
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import runtime
from app.findings.store import (Alert, AuditLog, JobRun, audit, get_interval,
                                set_interval)
from app.notifications import slack

JOBS = {"collect": "Authelia collection", "sync": "BloodHound upload", "queries": "Query run"}


def add_settings_routes(app: FastAPI, engine, page, login_needed, check_csrf,
                        client_factory) -> None:

    def show(request, code=200, **values):
        env = os.environ.get
        config = [
            ("Authelia mode", env("AUTHELIA_MODE", "file")),
            ("Log level", env("LOG_LEVEL", "INFO")),
            ("Authelia config folder", env("AUTHELIA_CONFIG_DIR", "lab/authelia/config")),
            ("Authelia instance ID", env("AUTHELIA_INSTANCE_ID", "authelia-lab")),
            ("BloodHound URL", env("BLOODHOUND_URL", "http://localhost:8080")),
            ("BloodHound link URL", env("BLOODHOUND_PUBLIC_URL", "http://localhost:8080")),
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
                        alert=alert, overrides=runtime.stored(s), levels=runtime.LEVELS,
                        audits=s.scalars(select(AuditLog).order_by(AuditLog.id.desc())
                                         .limit(20)).all(),
                        sync_minutes=get_interval(s, 30, "sync_interval_minutes"),
                        query_minutes=get_interval(s, 30, "query_interval_minutes"),
                        **values)

    @app.get("/settings")
    def settings(request: Request):
        login_needed(request)
        return show(request)

    @app.post("/settings/interval")
    def save_interval(request: Request, csrf: str = Form(""), minutes: str = Form(""),
                      sync_minutes: str = Form(""), query_minutes: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        values = {"sync_interval_minutes": sync_minutes or minutes,
                  "query_interval_minutes": query_minutes or minutes}
        if not all(v.isdecimal() and 1 <= int(v) <= 1440 for v in values.values()):
            return show(request, 400, error="Interval must be 1 to 1440 minutes.")
        with Session(engine) as s:
            for key, value in values.items():
                set_interval(s, int(value), key)
            audit(s, "intervals_saved", **values)
        return show(request, message="Intervals saved.")

    @app.post("/settings/config")
    def save_config(request: Request, csrf: str = Form(""), authelia_dir: str = Form(""),
                    bloodhound_url: str = Form(""), bloodhound_public_url: str = Form(""),
                    log_level: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        values = {"authelia_dir": authelia_dir, "bloodhound_url": bloodhound_url,
                  "bloodhound_public_url": bloodhound_public_url, "log_level": log_level}
        try:
            with Session(engine) as s:
                runtime.save(s, values)
                runtime.apply(s)
                audit(s, "config_saved", **runtime.stored(s))
        except ValueError as exc:
            return show(request, 400, error=str(exc))
        return show(request, message="Configuration saved.")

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
