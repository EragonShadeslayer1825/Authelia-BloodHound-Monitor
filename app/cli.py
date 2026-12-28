"""app migrate | import-queries FILE | worker | upload | run-queries"""
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    command = args.pop(0) if args else ""
    from app.bloodhound.client import load_env
    load_env()
    if command in ("upload", "run-queries"):
        from app.runtime import refresh
        refresh()
    if command == "migrate":
        from app.findings.store import open_database
        open_database()
        print("Database is up to date.")
    elif command == "import-queries" and len(args) == 1:
        from sqlalchemy.orm import Session

        from app.findings.store import audit, open_database
        from app.queries import import_yaml
        try:
            with Session(open_database()) as s:
                count = import_yaml(s, Path(args[0]).read_text(encoding="utf-8"))
                audit(s, "queries_imported", count=count, via="cli")
        except (OSError, ValueError) as exc:
            print(f"Import failed: {exc}", file=sys.stderr)
            return 1
        print(f"Imported {count} queries.")
    elif command == "worker":
        from app.worker import main as worker
        worker(args)
    elif command == "upload":
        from app.upload_graph import main as upload
        return upload(args)
    elif command == "run-queries":
        from app.run_queries import main as run
        return run(args)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
