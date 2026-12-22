#!/usr/bin/env python3
"""Stand-in for ``credstore put <id> --replace --fields-fd N`` against the throwaway store."""

import json
import os
import sys
import urllib.request

fields = json.load(os.fdopen(int(sys.argv[sys.argv.index("--fields-fd") + 1])))
url = f"{os.environ['HEARE_CREDENTIAL_STORE_URL']}/api/credentials/{sys.argv[2]}"
req = urllib.request.Request(url, data=json.dumps({"fields": fields}).encode(), method="PUT")
urllib.request.urlopen(req, timeout=10).close()
