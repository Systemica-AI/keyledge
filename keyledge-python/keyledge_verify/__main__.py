"""Module entry point for python -m keyledge_verify."""
import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
