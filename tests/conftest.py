"""Test setup: isolated temp DB + offline LLM. Must run before backend modules are imported."""
import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="chakra-test-")
os.environ["DB_PATH"] = str(Path(_tmp) / "test.db")
os.environ["LLM_PROVIDER"] = "offline"
os.environ["DEMO_MODE"] = "true"
# tests must not depend on the developer's .env (e.g. a SOC_TOKEN written by start_public.sh)
for key, value in {"SOC_TOKEN": "", "ALLOW_DEMO_TOOLS": "false", "CLIENT_IP_HEADER": "", "XFF_TRUSTED_HOPS": "1",
                   "CANARY_BASE_URL": "http://localhost:8000/c", "PUBLIC_BASE_URL": "", "TRUSTED_IPS": "",
                   "MIRAGE_USE_LLM": "false", "DETECTIVE_USE_LLM": "true", "LLM_MAX_CALLS_PER_MIN": "4"}.items():
    os.environ[key] = value
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
