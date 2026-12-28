"""Query management pages. Every route needs a login; every change needs CSRF."""
import requests
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import PlainTextResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import queries
from app.findings.store import Query, QueryRun, result_rows

EMPTY = {"id": "", "name": "", "description": "", "cypher": "", "severity": "medium",
         "remediation": "", "owner": "", "tags": [], "result_limit": 500,
         "enabled": True, "alerting": True, "interval_minutes": 0, "dedup": "row"}


def add_query_routes(app: FastAPI, engine, page, login_needed, check_csrf,
                     client_factory) -> None:

    def listing(request, code=200, **values):
        with Session(engine) as s:
            runs = {r.query_id: r for r in s.scalars(select(QueryRun).order_by(QueryRun.id))}
            return page(request, "queries", code, rows=queries.all_queries(s),
                        runs=runs, **values)

    def editor(request, q, new, code=200, error="", found=None):
        return page(request, "query", code, q=q, new=new, error=error, found=found,
                    severities=queries.SEVERITIES)

    @app.get("/queries")
    def query_list(request: Request):
        login_needed(request)
        return listing(request)

    @app.get("/queries/new")
    def new_query(request: Request):
        login_needed(request)
        return editor(request, EMPTY, True)

    @app.get("/queries/export")
    def export(request: Request):
        login_needed(request)
        with Session(engine) as s:
            return PlainTextResponse(queries.export_yaml(s), headers={
                "Content-Disposition": 'attachment; filename="queries.yml"'})

    @app.post("/queries/import")
    def import_queries(request: Request, csrf: str = Form(""), text: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        if len(text) > 200_000:
            return listing(request, 400, error="Import is too large.")
        try:
            with Session(engine) as s:
                count = queries.import_yaml(s, text)
        except ValueError as exc:
            return listing(request, 400, error=str(exc))
        print(f"audit: imported {count} queries", flush=True)
        return listing(request, message=f"Imported {count} queries.")

    def submit(request, save, form):
        login_needed(request)
        check_csrf(request, form["csrf"])
        new = bool(form["new"])
        raw = {**form, "enabled": bool(form["enabled"]), "alerting": bool(form["alerting"])}
        shown = {**EMPTY, **raw, "tags": form["tags"].split(",")}
        try:
            q = queries.clean(raw)
            with Session(engine) as s:
                if save:
                    if new and s.get(Query, q["id"]):
                        raise ValueError("A query with this ID already exists")
                    queries.save(s, q)
                    s.commit()
                    print(f"audit: saved query {q['id']}", flush=True)
                    return RedirectResponse("/queries", 303)
            found = sorted({line for line, _ in
                            result_rows(client_factory().cypher(q["cypher"]))})
        except ValueError as exc:
            return editor(request, shown, new, 400, str(exc))
        except (RuntimeError, requests.RequestException) as exc:
            return editor(request, shown, new, 502, f"BloodHound: {type(exc).__name__}: "
                          f"{str(exc)[:200]}")
        return editor(request, shown, new, found=found)

    def form_fields(csrf: str = Form(""), new: str = Form(""), id: str = Form(""),
                    name: str = Form(""), description: str = Form(""),
                    severity: str = Form(""), cypher: str = Form(""),
                    remediation: str = Form(""), tags: str = Form(""),
                    owner: str = Form(""), result_limit: str = Form(""),
                    enabled: str = Form(""), alerting: str = Form(""),
                    interval_minutes: str = Form(""),
                    dedup: str = Form("")) -> dict:
        return dict(locals())

    @app.post("/queries/save")
    def save_query(request: Request, form: dict = Depends(form_fields)):
        return submit(request, True, form)

    @app.post("/queries/test")
    def test_query(request: Request, form: dict = Depends(form_fields)):
        return submit(request, False, form)

    @app.get("/queries/{query_id}")
    def edit_query(request: Request, query_id: str):
        login_needed(request)
        with Session(engine) as s:
            row = s.get(Query, query_id)
            if row is None:
                raise HTTPException(404)
            return editor(request, queries.as_dict(row), False)

    @app.post("/queries/{query_id}/toggle")
    def toggle(request: Request, query_id: str, csrf: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        with Session(engine) as s:
            row = s.get(Query, query_id)
            if row is None:
                raise HTTPException(404)
            row.enabled = not row.enabled
            print(f"audit: query {row.id} enabled={row.enabled}", flush=True)
            s.commit()
        return RedirectResponse("/queries", 303)

    @app.post("/queries/{query_id}/delete")
    def delete_query(request: Request, query_id: str, csrf: str = Form(""),
                     confirm: str = Form("")):
        login_needed(request)
        check_csrf(request, csrf)
        if not confirm:
            raise HTTPException(400, "Tick the box to confirm.")
        with Session(engine) as s:
            queries.delete(s, query_id)
        print(f"audit: deleted query {query_id}", flush=True)
        return RedirectResponse("/queries", 303)
