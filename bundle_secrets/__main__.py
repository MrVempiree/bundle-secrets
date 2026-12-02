"""Allow `python -m bundle_secrets <url>`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
