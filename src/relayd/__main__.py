"""``python -m relayd``: the daemon entrypoint."""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import signal
import sys

from . import AUTHOR, VERSION
from .control import ControlServer, default_root, default_socket
from .errors import RelayError
from .service import Service

# sysexits.h: the unit maps this to a permanent stop, not a restart loop.
EX_CONFIG = 78


def _configure(verbose):
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(message)s",
    )


async def _serve(args):
    root = args.root or default_root()
    socket_path = args.socket or default_socket()
    service = Service(
        root,
        binary=args.binary,
        front_binary=args.front_binary,
        api_port=args.api_port,
        username=args.user,
        password=args.password or None,
        legacy_password=args.legacy_password or None,
        auth_grace=args.auth_grace,
    )
    await service.start()
    control = ControlServer(socket_path, service)
    try:
        await control.start()
    except BaseException:
        await service.stop()
        raise
    logging.getLogger("relayd").warning(
        "relayd %s listening on %s, control socket %s",
        VERSION,
        service.settings.bind_ip,
        socket_path,
    )
    stop = asyncio.Event()
    reload_tasks = set()
    loop = asyncio.get_running_loop()

    def _on_reload():
        if reload_tasks:
            return

        async def _do_reload():
            try:
                await service.reload()
            except Exception:  # noqa: BLE001
                logging.getLogger("relayd").exception("SIGHUP reload failed")

        task = asyncio.create_task(_do_reload(), name="relayd-reload")
        reload_tasks.add(task)
        task.add_done_callback(reload_tasks.discard)

    for name in ("SIGINT", "SIGTERM"):
        with contextlib.suppress(NotImplementedError, AttributeError, ValueError):
            loop.add_signal_handler(getattr(signal, name), stop.set)
    with contextlib.suppress(NotImplementedError, AttributeError, ValueError):
        loop.add_signal_handler(signal.SIGHUP, _on_reload)
    try:
        await stop.wait()
    finally:
        for task in list(reload_tasks):
            task.cancel()
        if reload_tasks:
            await asyncio.gather(*reload_tasks, return_exceptions=True)
        await control.stop()
        await service.stop()
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="relayd", description=__doc__)
    parser.add_argument("--verbose", "-v", action="store_true")
    subparsers = parser.add_subparsers(dest="command")
    run = subparsers.add_parser("run", help="run the daemon in the foreground")
    run.add_argument("--root", default=None, help="state directory (default /etc/relayd)")
    run.add_argument("--socket", default=None, help="control socket path")
    run.add_argument(
        "--binary",
        default=os.environ.get("RELAYD_BINARY", "sing-box"),
        help="engine binary",
    )
    run.add_argument(
        "--front-binary",
        default=os.environ.get("RELAYD_FRONT_BINARY", None),
        help="Rust data-plane binary (default: auto-detect relayd-front, or 'python' to force Python front)",
    )
    run.add_argument("--api-port", type=int, default=None)
    run.add_argument("--user", default=os.environ.get("RELAYD_USER", "relayd"))
    run.add_argument(
        "--password",
        default=os.environ.get("RELAYD_PASSWORD", ""),
        help="one shared secret for every port (weaker than the default)",
    )
    run.add_argument(
        "--legacy-password",
        default=os.environ.get("RELAYD_LEGACY_PASSWORD", ""),
        help="accept this old shared secret for --auth-grace seconds only",
    )
    run.add_argument(
        "--auth-grace",
        type=int,
        default=None,
        help="seconds a rotated or legacy secret stays valid",
    )
    if argv is None:
        argv = sys.argv[1:]
    if "--version" in argv:
        print(f"relayd {VERSION} by {AUTHOR}")
        return 0
    args = parser.parse_args(argv)
    if args.command not in (None, "run"):
        parser.error(f"unknown command {args.command!r}")
    _configure(getattr(args, "verbose", False))
    if not hasattr(args, "root"):
        parser.error("run the daemon with: python -m relayd run")
    try:
        return asyncio.run(_serve(args))
    except RelayError as exc:
        # A configuration fault is permanent: say so once and stop. The unit has
        # RestartPreventExitStatus=78 so systemd does not retry for ever.
        logging.getLogger("relayd").error("cannot start: %s", exc)
        return EX_CONFIG
    except OSError as exc:
        logging.getLogger("relayd").error("cannot start: %s", exc)
        return EX_CONFIG


if __name__ == "__main__":
    raise SystemExit(main())
