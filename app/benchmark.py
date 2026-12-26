"""Time collection and graph building on synthetic data. Nothing is uploaded.

    python -m app.benchmark
"""
import json
import tempfile
import time
from pathlib import Path

import yaml

from app.collectors.authelia_file_collector import collect_authelia_data
from app.opengraph.mapper import map_to_opengraph
from app.opengraph.validator import validate_opengraph

USERS, GROUPS, APPS, ACCESS = 10_000, 2_000, 1_000, 10_000


def generate(folder: Path, users=USERS, groups=GROUPS, apps=APPS, access=ACCESS):
    """Each app gets one rule; together the rules name `access` groups."""
    people = {f"user{i}": {"displayname": f"User {i}", "password": "not-a-real-hash",
                           "email": f"user{i}@example.test",
                           "groups": [f"group{i % groups}"]} for i in range(users)}
    per_app = access // apps
    rules = [{"domain": f"app{a}.example.test", "policy": "two_factor" if a % 2 else "one_factor",
              "subject": [f"group:group{(a * per_app + k) % groups}" for k in range(per_app)]}
             for a in range(apps)]
    config = folder / "configuration.yml"
    database = folder / "users_database.yml"
    config.write_text(yaml.safe_dump({"access_control": {"default_policy": "deny",
                                                         "rules": rules}}), encoding="utf-8")
    database.write_text(yaml.safe_dump({"users": people}), encoding="utf-8")
    return config, database


def timed(label, work):
    start = time.perf_counter()
    result = work()
    print(f"{label:<22}{time.perf_counter() - start:8.2f} s")
    return result


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        config, database = generate(folder)
        print(f"users_database.yml    {database.stat().st_size / 1e6:8.2f} MB (limit 5 MB)")
        data = timed("Collect", lambda: collect_authelia_data(
            config, database, "benchmark", allowed_root=folder))
        payload, _ = timed("Map to OpenGraph", lambda: map_to_opengraph(data))
        timed("Validate", lambda: validate_opengraph(payload))
        text = timed("Serialize", lambda: json.dumps(payload))
        graph = payload["graph"]
        print(f"{len(graph['nodes'])} nodes, {len(graph['edges'])} edges, "
              f"payload {len(text) / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
