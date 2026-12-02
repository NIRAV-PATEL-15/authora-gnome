"""Stand-in helper for client_test.js: answers every request with how it was started."""
import json
import os
import sys

for line in sys.stdin:
    req = json.loads(line)
    result = {"executable": sys.executable, "isolated": sys.flags.isolated,
              "ignoreEnvironment": sys.flags.ignore_environment,
              "env": {k: v for k, v in os.environ.items() if k.startswith("AUTHORA_")}}
    sys.stdout.write(json.dumps({"id": req["id"], "ok": True, "result": result}) + "\n")
    sys.stdout.flush()
