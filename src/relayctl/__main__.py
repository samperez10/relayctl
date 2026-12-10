"""``python -m relayctl`` behaves like the ``relayctl`` entry point."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
