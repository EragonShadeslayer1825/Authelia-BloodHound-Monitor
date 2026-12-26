from app.benchmark import generate
from app.collectors.authelia_file_collector import collect_authelia_data


def test_generator_output_is_readable(tmp_path):
    config, database = generate(tmp_path, users=20, groups=5, apps=4, access=8)
    data = collect_authelia_data(config, database, "t", allowed_root=tmp_path)
    assert len(data.users) == 20 and len(data.groups) == 5
