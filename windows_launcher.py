"""Windows entry point: double-click to open the full local dashboard."""
import os
from pathlib import Path
import sys
from cybwatch import main


if __name__ == "__main__":
    args = sys.argv[1:]
    auto_open = not args
    if not any(a == "--data" or a.startswith("--data=") for a in args):
        data = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "CybSpark" / "CybWatch" / "targets.json"
        args = ["--data", str(data), *args]
    main(args, open_browser=auto_open)
