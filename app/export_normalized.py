"""Export collected Authelia data into normalized JSON."""

from pathlib import Path

from app.collectors.authelia_file_collector import (
    collect_authelia_data,
    write_normalized_json,
)

# Project root directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Input files
CONFIG_PATH = BASE_DIR / "tests" / "fixtures" / "configuration.yml"
USERS_PATH = BASE_DIR / "tests" / "fixtures" / "users_database.yml"

# Output file
OUTPUT_PATH = BASE_DIR / "output" / "normalized.json"


def main():
    print("Starting Authelia data collection...")

    # Collect data into the canonical model
    data = collect_authelia_data(
        configuration_path=CONFIG_PATH,
        users_database_path=USERS_PATH,
        instance_id="authelia-lab",
    )

    # Create output directory if it doesn't exist
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    # Export normalized JSON
    write_normalized_json(data, OUTPUT_PATH)

    print("\nCollection successful!")
    print(f"Users: {len(data.users)}")
    print(f"Groups: {len(data.groups)}")
    print(f"Applications: {len(data.applications)}")
    print(f"Access Rules: {len(data.access_rules)}")
    print(f"OIDC Clients: {len(data.oidc_clients)}")
    print(f"\nNormalized JSON saved to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()