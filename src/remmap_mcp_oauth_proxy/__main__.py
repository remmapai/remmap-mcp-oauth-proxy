"""Allow running via python -m remmap_mcp_oauth_proxy."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
