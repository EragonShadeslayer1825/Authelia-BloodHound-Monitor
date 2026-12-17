from app.collectors.authelia_file_collector import load_users

FIXTURE = "tests/fixtures/users_database.yml"


def test_reads_all_users():
    users = load_users(FIXTURE)
    assert [u.username for u in users] == ["alice", "bob", "carol"]


def test_disabled_and_groups():
    users = {u.username: u for u in load_users(FIXTURE)}
    assert users["carol"].disabled is True
    assert users["alice"].groups == ["admins", "dev"]


def test_password_is_never_kept():
    for u in load_users(FIXTURE):
        assert "FAKE_HASH" not in str(u)