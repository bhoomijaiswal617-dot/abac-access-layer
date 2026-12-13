import os
import sys
import tempfile

sys.path.insert(0, "src")
os.environ["AUDIT_LOG"] = os.path.join(tempfile.mkdtemp(), "audit.log")  # keep test logs separate