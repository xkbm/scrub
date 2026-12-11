"""Throughput benchmark for scrub on a realistic multi-megabyte log payload."""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__future__)?))
