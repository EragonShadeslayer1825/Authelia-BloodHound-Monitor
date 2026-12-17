import json
import pytest

from app.collectors.authelia_file_collector import (
    MAX_YAML_BYTES, collect_authelia_data, load_users,
)
from app.export_normalized import main

CFG = "access_control:\n  default_policy: deny\n  rules:\n    - domain: a.lab\n      policy: bypass\n"
USERS = "users:\n  u1:\n    displayname: U\n    email: u@x\n    password: 'FAKEHASH123'\n    groups: [g1]\n"


def _setup(tmp_path):
    (tmp_path / "configuration.yml").write_text(CFG)
    (tmp_path / "users_database.yml").write_text(USERS)
    return tmp_path / "configuration.yml", tmp_path / "users_database.yml"


def test_help_exits_without_collecting(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as e:
        main(["--help"])
    assert e.value.code == 0
    assert "--users-database" in capsys.readouterr().out
    assert not (tmp_path / "output").exists()


def test_cli_explicit_paths_and_version(tmp_path):
    cfg, users = _setup(tmp_path)
    out = tmp_path / "o" / "n.json"
    rc = main(["--config", str(cfg), "--users-database", str(users),
               "--instance-id", "t", "--source-version", "4.39.28",
               "--output", str(out)])
    assert rc == 0
    d = json.loads(out.read_text())
    assert d["instance_id"] == "t"
    assert d["metadata"]["source_version"] == "4.39.28"
    assert "FAKEHASH123" not in out.read_text()


def test_cli_failure_returns_nonzero(tmp_path, capsys):
    rc = main(["--config", str(tmp_path / "nope.yml"), "--output", str(tmp_path / "o.json")])
    assert rc == 1
    assert "Collection failed" in capsys.readouterr().err


def test_traversal_outside_root_rejected(tmp_path):
    root = tmp_path / "root"; root.mkdir()
    cfg, users = _setup(tmp_path)  # files live in tmp_path, not root
    with pytest.raises(ValueError, match="outside"):
        collect_authelia_data(cfg, users, allowed_root=root)


def test_dotdot_traversal_rejected(tmp_path):
    root = tmp_path / "root"; root.mkdir()
    _setup(tmp_path)
    with pytest.raises(ValueError, match="outside"):
        load_users(root / ".." / "users_database.yml", allowed_root=root)


def test_symlink_escape_rejected(tmp_path):
    root = tmp_path / "root"; root.mkdir()
    _, users = _setup(tmp_path)
    link = root / "users_database.yml"
    try:
        link.symlink_to(users)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this system")
    with pytest.raises(ValueError, match="outside"):
        load_users(link, allowed_root=root)


def test_directory_not_file_rejected(tmp_path):
    with pytest.raises(ValueError):
        load_users(tmp_path)


def test_oversized_file_rejected(tmp_path):
    big = tmp_path / "users_database.yml"
    big.write_text("users: {}\n" + "#" * (MAX_YAML_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        load_users(big)


def test_output_deterministic_except_timestamp(tmp_path):
    cfg, users = _setup(tmp_path)
    a = collect_authelia_data(cfg, users, "t").to_dict()
    b = collect_authelia_data(cfg, users, "t").to_dict()
    a["metadata"].pop("collected_at"); b["metadata"].pop("collected_at")
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_wildcard_domain_flagged_and_regex_not_an_application(tmp_path):
    (tmp_path / "configuration.yml").write_text(
        "access_control:\n  default_policy: deny\n  rules:\n"
        "    - domain: ['*.lab.local', 'app.lab.local']\n      policy: one_factor\n"
        "      subject: [['group:a', 'group:b'], 'user:bob']\n"
        "    - domain_regex: '^user-(?P<User>\\w+)\\.lab\\.local$'\n      policy: deny\n"
    )
    (tmp_path / "users_database.yml").write_text("users: {}\n")
    d = collect_authelia_data(tmp_path / "configuration.yml", tmp_path / "users_database.yml", "t")
    apps = {a.domain: a.is_wildcard for a in d.applications}
    assert apps == {"*.lab.local": True, "app.lab.local": False}
    assert d.access_rules[0].subjects == [["group:a", "group:b"], ["user:bob"]]  # OR of AND
    assert d.access_rules[1].domain_regex and len(d.applications) == 2
