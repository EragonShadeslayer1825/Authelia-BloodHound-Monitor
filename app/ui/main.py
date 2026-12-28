"""Web UI: login, dashboard and findings.

    python -m app.ui.main          (http://localhost:8000)

Needs UI_PASSWORD (12+ characters) in .env.
"""
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import (HTMLResponse, JSONResponse, PlainTextResponse,
                               RedirectResponse)
from jinja2 import DictLoader, Environment
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from app import runtime
from app.bloodhound.client import BloodHoundClient, load_env
from app.findings.store import Alert, Finding, JobRun, Query, QueryRun, Setting, open_database, audit
from app.log import event
from app.notifications.slack import explore_url
from app.queries import all_queries, import_yaml
from app.ui.query_routes import add_query_routes
from app.ui.settings_routes import add_settings_routes
from app.ui.templates import TEMPLATES

SEVERITIES = ["critical", "high", "medium", "low"]
STATUSES = ["open", "acknowledged", "resolved", "false_positive"]
MAX_FAILURES, WINDOW = 5, 300  # login attempts per address, per 5 minutes
PAGE = 50
MAX_REQUESTS, MINUTE = 120, 60  # per address


def _bloodhound() -> BloodHoundClient:
    return BloodHoundClient.from_env(
        os.environ.get("BLOODHOUND_URL", "http://localhost:8080"), "QUERY")


def create_app(password: str, database_url: str | None = None,
               client_factory=_bloodhound) -> FastAPI:
    if len(password) < 12:
        raise ValueError("UI_PASSWORD must be at least 12 characters")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SessionMiddleware,
                       secret_key=os.environ.get("UI_SECRET") or secrets.token_hex(32),
                       same_site="strict", max_age=8 * 3600,
                       https_only=os.environ.get("UI_HTTPS") == "1")
    engine = open_database(database_url)
    with Session(engine) as s:
        runtime.apply(s)
    env = Environment(loader=DictLoader(TEMPLATES), autoescape=True)
    failures: dict[str, list[float]] = {}

    hits: dict[str, int] = {}
    window = [time.monotonic()]

    @app.middleware("http")
    async def rate_limit(request: Request, call_next):
        if request.url.path not in ("/healthz", "/readyz"):
            if time.monotonic() - window[0] >= MINUTE:
                window[0] = time.monotonic()
                hits.clear()
            who = request.client.host if request.client else "?"
            hits[who] = hits.get(who, 0) + 1
            if hits[who] > MAX_REQUESTS:
                return PlainTextResponse("Too many requests. Wait a minute.", 429,
                                         headers={"Retry-After": str(MINUTE)})
        return await call_next(request)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            "frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    def page(request: Request, name: str, code: int = 200, **values) -> HTMLResponse:
        csrf = request.session.setdefault("csrf", secrets.token_urlsafe(24))
        return HTMLResponse(env.get_template(name).render(
            csrf=csrf, signed_in=request.session.get("user", False), **values), code)

    def check_csrf(request: Request, token: str) -> None:
        expected = request.session.get("csrf", "")
        if not expected or not hmac.compare_digest(token.encode(), expected.encode()):
            raise HTTPException(403, "Form expired. Reload the page and try again.")

    def login_needed(request: Request):
        if not request.session.get("user"):
            raise HTTPException(303, headers={"Location": "/login"})

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz():
        try:
            with engine.connect() as c:
                c.execute(text("SELECT 1"))
        except Exception:  # never expose database details
            return JSONResponse({"status": "database unavailable"}, 503)
        return {"status": "ready"}

    @app.get("/metrics")
    def metrics(request: Request):
        token = os.environ.get("METRICS_TOKEN", "")
        given = request.headers.get("authorization", "").removeprefix("Bearer ")
        if not (token and hmac.compare_digest(given.encode(), token.encode())):
            raise HTTPException(404)
        with Session(engine) as s:
            lines = [f'monitor_findings{{status="{st}",severity="{sv}"}} {n}'
                     for st, sv, n in s.execute(select(
                         Finding.status, Finding.severity, func.count())
                         .group_by(Finding.status, Finding.severity))]
            lines += [f'monitor_alerts{{status="{st}"}} {n}' for st, n in s.execute(
                select(Alert.status, func.count()).group_by(Alert.status))]
            failed_jobs = s.scalar(select(func.count()).select_from(JobRun)
                                   .where(JobRun.ok.is_(False)))
            failed_queries = s.scalar(select(func.count()).select_from(QueryRun)
                                      .where(QueryRun.ok.is_(False)))
            lines += [f"monitor_job_failures_total {failed_jobs}",
                      f"monitor_query_failures_total {failed_queries}"]
            lines += [f"monitor_{row.key[7:]} {row.value}" for row in s.scalars(
                select(Setting).where(Setting.key.startswith("metric:")))]
        return PlainTextResponse("\n".join(lines) + "\n")

    @app.get("/login")
    def login_form(request: Request):
        return page(request, "login")

    @app.post("/login")
    def login(request: Request, csrf: str = Form(""), pw: str = Form("")):
        check_csrf(request, csrf)
        who = request.client.host if request.client else "?"
        recent = [t for t in failures.get(who, []) if time.time() - t < WINDOW]
        if len(recent) >= MAX_FAILURES:
            return page(request, "login", 429, error="Too many attempts. Wait 5 minutes.")
        if not hmac.compare_digest(pw.encode(), password.encode()):
            failures[who] = recent + [time.time()]
            with Session(engine) as s:
                audit(s, "login_failed", address=who)
            return page(request, "login", 401, error="Wrong password.")
        failures.pop(who, None)
        request.session.clear()
        request.session["user"] = True
        with Session(engine) as s:
            audit(s, "login", address=who)
        return RedirectResponse("/", 303)

    @app.post("/logout")
    def logout(request: Request, csrf: str = Form("")):
        check_csrf(request, csrf)
        if request.session.get("user"):
            with Session(engine) as s:
                audit(s, "logout")
        request.session.clear()
        return RedirectResponse("/login", 303)

    @app.get("/")
    def dashboard(request: Request):
        login_needed(request)
        with Session(engine) as s:
            counts = dict(s.execute(
                select(Finding.severity, func.count()).where(Finding.status == "open")
                .group_by(Finding.severity)).all())
            last_run = s.scalar(select(func.max(QueryRun.ran_at)))
            failed = s.scalars(select(QueryRun).where(QueryRun.ok.is_(False))
                               .order_by(QueryRun.id.desc()).limit(5)).all()
            alerts = s.execute(
                select(Alert, Finding).join(Finding, Finding.id == Alert.finding_id)
                .order_by(Alert.sent_at.desc().nulls_last()).limit(10)).all()
            def latest(job, ok=None):
                q = select(JobRun).where(JobRun.job == job)
                if ok is not None:
                    q = q.where(JobRun.ok.is_(ok))
                return s.scalars(q.order_by(JobRun.id.desc()).limit(1)).first()

            health = [(label, latest(job), latest(job, True)) for label, job in (
                ("Authelia collection", "collect"), ("BloodHound upload", "sync"),
                ("Query run", "queries"))]
            slack = s.scalars(select(Alert).where(Alert.attempts > 0)
                              .order_by(Alert.finding_id.desc()).limit(1)).first()
            return page(request, "dashboard", severities=SEVERITIES, counts=counts,
                        health=health, slack=slack,
                        last_run=last_run, failed=failed, alerts=alerts)

    @app.get("/findings")
    def findings(request: Request, severity: str = "", status: str = "",
                 query: str = "", tag: str = "", p: int = 1):
        login_needed(request)
        q = select(Finding).order_by(Finding.last_seen.desc(), Finding.id)
        if severity in SEVERITIES:
            q = q.where(Finding.severity == severity)
        if status in STATUSES:
            q = q.where(Finding.status == status)
        p = max(p, 1)
        with Session(engine) as s:
            saved = all_queries(s)
            if query:
                q = q.where(Finding.query_id == query)
            if tag:
                q = q.where(Finding.query_id.in_(
                    [x.id for x in saved if tag in (x.tags or [])]))
            rows = s.scalars(q.offset((p - 1) * PAGE).limit(PAGE + 1)).all()
            return page(request, "findings", rows=rows[:PAGE], more=len(rows) > PAGE,
                        p=p, severity=severity, status=status, query=query, tag=tag,
                        queries=saved,
                        tags=sorted({t for x in saved for t in (x.tags or [])}),
                        severities=SEVERITIES, statuses=STATUSES)

    @app.get("/findings/{finding_id}")
    def detail(request: Request, finding_id: int):
        login_needed(request)
        with Session(engine) as s:
            f = s.get(Finding, finding_id)
            if f is None:
                raise HTTPException(404)
            saved = s.get(Query, f.query_id)
            link = explore_url(os.environ.get("BLOODHOUND_PUBLIC_URL",
                                              "http://localhost:8080"),
                               saved.cypher if saved else "")
            return page(request, "detail", link=link, f=f, alert=s.get(Alert, finding_id),
                        raw=json.dumps(f.row, indent=2), statuses=STATUSES)

    @app.post("/findings/{finding_id}/status")
    def set_status(request: Request, finding_id: int, csrf: str = Form(""),
                   status: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        if status not in STATUSES:
            raise HTTPException(400)
        with Session(engine) as s:
            f = s.get(Finding, finding_id)
            if f is None:
                raise HTTPException(404)
            old = f.status
            f.status = status
            s.commit()
            audit(s, "finding_status", finding=finding_id, old=old, new=status)
            event("finding_resolved" if status == "resolved" else "finding_updated",
                  finding=finding_id, status=status)
        return RedirectResponse(f"/findings/{finding_id}", 303)

    add_query_routes(app, engine, page, login_needed, check_csrf, client_factory)
    add_settings_routes(app, engine, page, login_needed, check_csrf, client_factory)
    return app


if __name__ == "__main__":
    load_env()
    try:
        application = create_app(os.environ.get("UI_PASSWORD", ""))
    except ValueError as exc:
        sys.exit(str(exc))
    event("app_startup", component="ui")
    seed = Path("queries/default.yml")
    with Session(open_database()) as s:
        if seed.is_file() and not all_queries(s):
            import_yaml(s, seed.read_text(encoding="utf-8"))
    uvicorn.run(application, host=os.environ.get("UI_HOST", "127.0.0.1"), port=8000)
