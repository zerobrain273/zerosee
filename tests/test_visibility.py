import json
from pathlib import Path
import subprocess
import sys
import tempfile

with tempfile.TemporaryDirectory() as directory:
    ip = "192.0.2.1"
    snapshot = Path(directory) / "tcp.json"
    record = Path(directory) / "internetdb.json"
    snapshot.write_text(json.dumps({"format": "zerosee-tcp-1", "ip": ip, "ports": [
        {"port": 80, "state": "TIMEOUT"}, {"port": 8080, "state": "OPEN"}]}))
    record.write_text(json.dumps({"ip": ip, "ports": [80, 443]}))
    args = [sys.argv[1], "shodan", ip, "--compare", snapshot, "--record", record]
    result = subprocess.run(args, text=True, capture_output=True, check=True)
    for row in ["80  Shodan=RECORDED  Local=TIMEOUT", "443  Shodan=RECORDED  Local=NOT_CHECKED",
                "8080  Shodan=NOT_LISTED  Local=OPEN"]:
        assert row in result.stdout, result.stdout
    args[2] = "192.0.2.2"
    assert subprocess.run(args, capture_output=True).returncode == 2
