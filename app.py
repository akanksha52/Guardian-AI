"""Root Streamlit launcher.

Allows running the UI from repo root with:
    streamlit run app.py
"""
from __future__ import annotations

from pathlib import Path
import runpy


def main() -> None:
    target = Path(__file__).resolve().parent / "ui" / "app.py"
    if not target.exists():
        raise FileNotFoundError(f"Expected Streamlit app at: {target}")
    runpy.run_path(str(target), run_name="__main__")


if __name__ == "__main__":
    main()
