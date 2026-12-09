import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import os

# The good project's sources: base and CI images from Docker Hub, the registry it deploys from.
os.environ.setdefault("PERISKOPE_ALLOWED_SOURCES", "docker.io,registry.test")
