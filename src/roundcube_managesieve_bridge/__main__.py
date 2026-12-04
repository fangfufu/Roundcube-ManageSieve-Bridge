"""Module entrypoint for ``python -m roundcube_managesieve_bridge``."""

from __future__ import annotations

from roundcube_managesieve_bridge.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
