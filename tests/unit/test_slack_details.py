from datetime import datetime

from app.findings.store import Finding
from app.notifications.slack import message


def test_lists_users_and_groups_and_escapes():
    now = datetime(2026, 12, 27)
    f = Finding(id=1, query_name="Q", severity="low", summary="<!channel> -> admins",
                row={"source": "AUTHELIA:LAB:USER:X", "target": "authelia:lab:group:admins"},
                remediation="", first_seen=now, last_seen=now)
    text = message(f, "http://localhost:8080", "why")
    assert "Users: &lt;!channel&gt;" in text and "Groups: admins" in text
    assert "Why it matters: why" in text and "<!channel>" not in text
