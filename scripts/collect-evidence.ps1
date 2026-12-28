# Run from the project root, with BloodHound running and .env filled in.
python -m pip install -r requirements-dev.txt
New-Item -ItemType Directory -Force docs/evidence | Out-Null
python -m pytest -v 2>&1 | Tee-Object docs/evidence/test-run.txt
# Live tests run separately so .env values do not leak into the other tests
$env:RUN_LIVE = "1"
python -m pytest -v tests/integration/test_live_bloodhound.py 2>&1 | Tee-Object docs/evidence/live-run.txt
Remove-Item Env:RUN_LIVE
