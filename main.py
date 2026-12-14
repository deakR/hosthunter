import importlib.util
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

_spec = importlib.util.spec_from_file_location("hosthunter_backend_main", BACKEND_DIR / "main.py")
if _spec is None or _spec.loader is None:
    raise RuntimeError("Unable to load backend/main.py")

_backend_main = importlib.util.module_from_spec(_spec)
# Use a distinct module name because `uvicorn main:app` binds sys.modules["main"] to this file.
sys.modules[_spec.name] = _backend_main
_spec.loader.exec_module(_backend_main)

app = _backend_main.app

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
