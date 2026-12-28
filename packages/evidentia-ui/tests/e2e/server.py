"""Serve the API with the console from ``dist``, for the browser tests.

An installed package holds the console below ``evidentia_api/static``. A checkout has
it in ``dist``, and this script points the server there instead of copying it.
"""

import sys
from pathlib import Path

import evidentia_api.app as api
import uvicorn

api.STATIC_DIR = Path(__file__).resolve().parents[2] / "dist"
uvicorn.run(api.create_app(offline=True), host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
