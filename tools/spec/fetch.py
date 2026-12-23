# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Downloads ConnectSecure's API documentation and writes schema/connectsecure-openapi.json."""
import json
import pathlib
import sys
import urllib.request

import yaml

if len(sys.argv) != 2:
    sys.exit("usage: fetch.py https://<your pod>.myconnectsecure.com")

target = pathlib.Path(__file__).resolve().parents[2] / "schema" / "connectsecure-openapi.json"
# ConnectSecure's edge refuses urllib's default User-Agent.
request = urllib.request.Request(sys.argv[1].rstrip("/") + "/apidocs/swagger.yaml", headers={"User-Agent": "curl/8"})
with urllib.request.urlopen(request, timeout=60) as response:
    spec = yaml.load(response.read(), Loader=yaml.SafeLoader)

before = set(json.loads(target.read_text())["paths"]) if target.exists() else set()
after = set(spec["paths"])
target.write_text(json.dumps(spec, indent=2, ensure_ascii=False, default=str) + "\n")
print(f"{len(after)} paths written to {target}")
for label, paths in (("added", after - before), ("removed", before - after)):
    for path in sorted(paths):
        print(f"{label}: {path}")
