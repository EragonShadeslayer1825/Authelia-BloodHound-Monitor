"""HTML templates. Jinja escapes every value."""

_BASE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authelia monitor</title><style>
body{font-family:system-ui,sans-serif;max-width:60rem;margin:auto;padding:1rem}
nav{display:flex;gap:1rem;align-items:center;margin-bottom:1rem}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ccc;padding:.4rem;text-align:left}
.cards{display:flex;gap:1rem;flex-wrap:wrap}.card{border:1px solid #ccc;border-radius:6px;padding:.8rem 1.5rem}
form.inline{display:inline}textarea{width:100%;font-family:monospace}.ok{color:#176b2c}pre{background:#f4f4f4;padding:.8rem;overflow:auto}.error{color:#b00020}
</style></head><body>
{% if signed_in %}<nav><a href="/">Dashboard</a><a href="/findings">Findings</a><a href="/queries">Queries</a><a href="/settings">Settings and health</a>
<form class="inline" method="post" action="/logout"><input type="hidden" name="csrf" value="{{csrf}}">
<button>Log out</button></form></nav>{% endif %}
{% block body %}{% endblock %}</body></html>"""


def _page(body: str) -> str:
    return '{% extends "base" %}{% block body %}' + body + "{% endblock %}"


TEMPLATES = {
    "base": _BASE,
    "login": _page("""<h1>Sign in</h1>{% if error %}<p class="error">{{error}}</p>{% endif %}
<form method="post" action="/login"><input type="hidden" name="csrf" value="{{csrf}}">
<label>Password <input type="password" name="pw" required autofocus></label>
<button>Sign in</button></form>"""),
    "dashboard": _page("""<h1>Dashboard</h1><h2>Open findings</h2><div class="cards">
{% for s in severities %}<a class="card" href="/findings?status=open&severity={{s}}">
{{s|title}}: <b>{{counts.get(s, 0)}}</b></a>{% endfor %}</div>
<p>Last successful or failed query run (UTC):
{{last_run.strftime('%Y-%m-%d %H:%M') if last_run else 'never'}}</p>
<h2>Connector health (UTC)</h2><table><tr><th>Connector</th><th>State</th><th>Last success</th></tr>
{% for label, last, good in health %}<tr><td>{{label}}</td>
<td>{{'unknown' if not last else 'ok' if last.ok else 'failed'}}</td>
<td>{{good.ran_at.strftime('%Y-%m-%d %H:%M') if good else 'never'}}</td></tr>{% endfor %}
<tr><td>Slack</td><td>{{'unknown' if not slack else slack.status}}</td>
<td>{{slack.sent_at.strftime('%Y-%m-%d %H:%M') if slack and slack.sent_at else '-'}}</td></tr></table>
<h2>Recent alerts</h2><table><tr><th>Finding</th><th>Delivery</th></tr>
{% for a, f in alerts %}<tr><td><a href="/findings/{{f.id}}">{{f.query_name}}: {{f.summary}}</a></td>
<td>{{a.status}}</td></tr>{% else %}<tr><td colspan="2">None yet.</td></tr>{% endfor %}</table>
<h2>Recent query failures</h2><table>
{% for r in failed %}<tr><td>{{r.ran_at.strftime('%Y-%m-%d %H:%M')}}</td><td>{{r.query_id}}</td>
<td>{{r.error}}</td></tr>{% else %}<tr><td>None.</td></tr>{% endfor %}</table>"""),
    "findings": _page("""<h1>Findings</h1><form method="get">
<select name="severity"><option value="">All severities</option>{% for s in severities %}
<option {{'selected' if s == severity}}>{{s}}</option>{% endfor %}</select>
<select name="status"><option value="">All statuses</option>{% for s in statuses %}
<option {{'selected' if s == status}}>{{s}}</option>{% endfor %}</select>
<select name="query"><option value="">All queries</option>{% for x in queries %}
<option value="{{x.id}}" {{'selected' if x.id == query}}>{{x.name}}</option>{% endfor %}</select>
<select name="tag"><option value="">All tags</option>{% for t in tags %}
<option {{'selected' if t == tag}}>{{t}}</option>{% endfor %}</select>
<button>Filter</button></form>
<table><tr><th>ID</th><th>Severity</th><th>Query</th><th>Affected</th><th>Status</th></tr>
{% for f in rows %}<tr><td><a href="/findings/{{f.id}}">{{f.id}}</a></td><td>{{f.severity}}</td>
<td>{{f.query_name}}</td><td>{{f.summary}}</td><td>{{f.status}}</td></tr>
{% else %}<tr><td colspan="5">No findings.</td></tr>{% endfor %}</table>
<p>{% if p > 1 %}<a href="?severity={{severity|urlencode}}&status={{status|urlencode}}&query={{query|urlencode}}&tag={{tag|urlencode}}&p={{p-1}}">Previous</a>{% endif %}
{% if more %}<a href="?severity={{severity|urlencode}}&status={{status|urlencode}}&query={{query|urlencode}}&tag={{tag|urlencode}}&p={{p+1}}">Next</a>{% endif %}</p>"""),
    "detail": _page("""<h1>Finding #{{f.id}}</h1><table>
<tr><th>Query</th><td>{{f.query_name}}</td></tr><tr><th>Severity</th><td>{{f.severity}}</td></tr>
<tr><th>Status</th><td>{{f.status}}</td></tr><tr><th>Affected</th><td>{{f.summary}}</td></tr>
<tr><th>First seen (UTC)</th><td>{{f.first_seen.strftime('%Y-%m-%d %H:%M')}}</td></tr>
<tr><th>Last seen (UTC)</th><td>{{f.last_seen.strftime('%Y-%m-%d %H:%M')}}</td></tr>
<tr><th>Times seen</th><td>{{f.occurrence_count}}</td></tr>
<tr><th>Slack alert</th><td>{{alert.status if alert else 'none'}}</td></tr>
<tr><th>Remediation</th><td>{{f.remediation}}</td></tr></table>
<h2>Set status</h2>{% for s in statuses if s != f.status %}
<form class="inline" method="post" action="/findings/{{f.id}}/status">
<input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="status" value="{{s}}">
<button>{{s|replace('_', ' ')}}</button></form>{% endfor %}
<p>A finding marked resolved reopens if the next run still finds it.</p>
<p><a href="{{link}}" rel="noreferrer" target="_blank">Open in BloodHound</a></p>
<h2>Raw result</h2><pre>{{raw}}</pre>"""),
}

TEMPLATES["queries"] = _page("""<h1>Queries</h1><p><a href="/queries/new">Add query</a> |
<a href="/queries/export">Export YAML</a></p>{% if message %}<p class="ok">{{message}}</p>{% endif %}
{% if error %}<p class="error">{{error}}</p>{% endif %}
<table><tr><th>Name</th><th>Severity</th><th>Enabled</th><th>Alerts</th><th>Last run</th></tr>
{% for q in rows %}<tr><td><a href="/queries/{{q.id}}">{{q.name}}</a></td><td>{{q.severity}}</td>
<td><form class="inline" method="post" action="/queries/{{q.id}}/toggle">
<input type="hidden" name="csrf" value="{{csrf}}"><button>{{'on' if q.enabled else 'off'}}</button></form></td>
<td>{{'yes' if q.alerting else 'no'}}</td><td>{% set r = runs.get(q.id) %}
{% if not r %}never{% elif r.ok %}{{r.rows}} rows{% else %}<span class="error">failed</span>{% endif %}</td></tr>
{% else %}<tr><td colspan="5">No saved queries yet. Run the worker once, or import below.</td></tr>{% endfor %}</table>
<h2>Import YAML</h2><form method="post" action="/queries/import">
<input type="hidden" name="csrf" value="{{csrf}}"><textarea name="text" rows="8" required></textarea>
<button>Import</button></form>""")

TEMPLATES["query"] = _page("""<h1>{{'New query' if new else q.name}}</h1>
{% if error %}<p class="error">{{error}}</p>{% endif %}
<form method="post" action="/queries/save"><input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="new" value="{{'1' if new else ''}}">
<p><label>ID <input name="id" value="{{q.id}}" required {{'' if new else 'readonly'}}></label></p>
<p><label>Name <input name="name" value="{{q.name}}" required size="50"></label></p>
<p><label>Description <input name="description" value="{{q.description}}" size="60"></label></p>
<p><label>Severity <select name="severity">{% for s in severities %}
<option {{'selected' if s == q.severity}}>{{s}}</option>{% endfor %}</select></label></p>
<p><label>Cypher (return paths or nodes, not tables)<textarea name="cypher" rows="8" required>{{q.cypher}}</textarea></label></p>
<p><label>Remediation <input name="remediation" value="{{q.remediation}}" size="60"></label></p>
<p><label>Tags (comma separated) <input name="tags" value="{{q.tags|join(', ')}}"></label></p>
<p><label>Owner <input name="owner" value="{{q.owner}}"></label></p>
<p><label>Result limit <input type="number" name="result_limit" value="{{q.result_limit}}" min="1" max="5000"></label></p>
<p><label>Run every (minutes, 0 = each cycle) <input type="number" name="interval_minutes" value="{{q.interval_minutes}}" min="0" max="10080"></label></p>
<p><label>Deduplicate by <select name="dedup"><option value="row" {{'selected' if q.dedup == 'row'}}>each result</option>
<option value="source" {{'selected' if q.dedup == 'source'}}>starting node</option></select></label></p>
<p><label><input type="checkbox" name="enabled" {{'checked' if q.enabled}}> Enabled</label>
<label><input type="checkbox" name="alerting" {{'checked' if q.alerting}}> Slack alerts</label></p>
<button>Save</button> <button formaction="/queries/test">Test without saving</button></form>
{% if found is not none %}<h2>Test result: {{found|length}} rows</h2><ul>
{% for line in found[:50] %}<li>{{line}}</li>{% endfor %}</ul>{% endif %}
{% if not new %}<h2>Delete</h2><form method="post" action="/queries/{{q.id}}/delete">
<input type="hidden" name="csrf" value="{{csrf}}">
<label><input type="checkbox" name="confirm" required> Delete this query and resolve its findings</label>
<button>Delete</button></form>{% endif %}""")

TEMPLATES["settings"] = _page("""<h1>Settings and health</h1>
{% if message %}<p class="ok">{{message}}</p>{% endif %}
{% if error %}<p class="error">{{error}}</p>{% endif %}
<h2>Health (times in UTC)</h2><p class="ok">Database: connected</p>
<table><tr><th>Job</th><th>Last result</th><th>Last run</th><th>Last success</th></tr>
{% for label, last, good in jobs %}<tr><td>{{label}}</td>
<td>{% if not last %}unknown{% elif last.ok %}ok{% else %}<span class="error">failed (see app logs)</span>{% endif %}</td>
<td>{{last.ran_at.strftime('%Y-%m-%d %H:%M') if last else 'never'}}</td>
<td>{{good.ran_at.strftime('%Y-%m-%d %H:%M') if good else 'never'}}</td></tr>{% endfor %}</table>
<p>Last Slack delivery: {{alert.status if alert else 'none yet'}}</p>
<form class="inline" method="post" action="/settings/check-bloodhound">
<input type="hidden" name="csrf" value="{{csrf}}"><button>Check BloodHound</button></form>
<form class="inline" method="post" action="/settings/test-slack">
<input type="hidden" name="csrf" value="{{csrf}}"><button>Send Slack test</button></form>
<h2>Intervals (minutes)</h2><form method="post" action="/settings/interval">
<input type="hidden" name="csrf" value="{{csrf}}">
<label>Sync <input type="number" name="sync_minutes" min="1" max="1440" value="{{sync_minutes|int}}" required></label>
<label>Queries <input type="number" name="query_minutes" min="1" max="1440" value="{{query_minutes|int}}" required></label>
<button>Save</button></form>
<h2>Change configuration</h2><p>Leave a field empty to use the deployment value.</p>
<form method="post" action="/settings/config"><input type="hidden" name="csrf" value="{{csrf}}">
<p><label>Authelia folder <input name="authelia_dir" value="{{overrides.authelia_dir}}" size="50"></label></p>
<p><label>BloodHound API URL <input name="bloodhound_url" value="{{overrides.bloodhound_url}}" size="50"></label></p>
<p><label>BloodHound link URL <input name="bloodhound_public_url" value="{{overrides.bloodhound_public_url}}" size="50"></label></p>
<p><label>Log level <select name="log_level"><option value="">Deployment value</option>{% for l in levels %}
<option {{'selected' if l == overrides.log_level}}>{{l}}</option>{% endfor %}</select></label></p>
<button>Save configuration</button></form>
<h2>Audit log (last 20, UTC)</h2><table>
{% for a in audits %}<tr><td>{{a.at.strftime('%Y-%m-%d %H:%M')}}</td><td>{{a.action}}</td><td>{{a.detail}}</td></tr>
{% else %}<tr><td>None yet.</td></tr>{% endfor %}</table>
<h2>Current configuration</h2><table>
{% for name, value in config %}<tr><th>{{name}}</th><td>{{value}}</td></tr>{% endfor %}</table>""")
