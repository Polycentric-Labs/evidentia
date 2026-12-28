"""`evidentia serve` implementation.

Invoked from :mod:`evidentia.cli.main` via the `serve` Typer command.
Uses ``subprocess.Popen`` against ``sys.executable -m uvicorn`` for
portability across Windows/macOS/Linux — per the Plan-agent pressure-test,
this pattern survives Ctrl+C on Windows consoles more reliably than
``uvicorn.run()`` in-process.

Dev mode (``--dev``) leaves frontend serving to the Vite dev server
(``npm run dev`` in ``packages/evidentia-ui/``) on port 5173; the
FastAPI server at 8000 enables permissive CORS so the two co-exist.
Production mode serves the bundled SPA from the wheel.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from evidentia_core.evidence_store import check_evidence_store_mode
from evidentia_core.rbac import Role, TenantRBACPolicy, load_rbac_policy_auto

from evidentia_api._egress import check_settings
from evidentia_api.caller import is_loopback_address
from evidentia_api.config_file import CONFIG_FILE_ENV
from evidentia_api.proxies import trusted_proxies
from evidentia_api.roles import LOOPBACK_ROLE_ENV, resolve_loopback_role, role_without_identity
from evidentia_api.server_log import JSON_LOGS_ENV, LOG_LEVEL_ENV, resolve_log_settings

logger = logging.getLogger(__name__)


def _policy_role(path: str) -> str:
    """Say which role the policy file gives a caller without an identity, and which setting decides it.

    The server process reads the file too. If it cannot, it says why and does not start.
    """
    try:
        policy = load_rbac_policy_auto(Path(path))
    except (OSError, ValueError):
        return "their role (default_role)"
    role = role_without_identity(policy).value
    if isinstance(policy, TenantRBACPolicy) and policy.policy_for_tenant(None) is None:
        return f"the role '{role}', because it names no default_tenant that it defines"
    return f"the role '{role}' (default_role)"


def _log_who_gets_in(host: str, role: Role, *, token: bool, policy_file: str) -> None:
    """Tell the operator who can use this server, before it refuses the first caller.

    Only this launcher knows the bind address. The server decides from each request and does not need it.
    """
    if host != "localhost" and not is_loopback_address(host):
        if token:
            logger.warning(
                "SECURITY: binding to %s makes this server reachable from your network. Every API request needs "
                "the token, which plain HTTP sends in clear text, so put a proxy that terminates TLS in front of it.",
                host,
            )
        else:
            logger.warning(
                "SECURITY: binding to %s with no API token configured. Unauthenticated requests from outside this "
                "machine, or from outside this container, will be refused with a 401. To let callers in, pass "
                "--auth-token-file or set EVIDENTIA_API_AUTH_TOKEN_FILE.",
                host,
            )
    elif policy_file and not token:
        logger.info(
            "The RBAC policy file gives callers on this machine %s. --loopback-role has no effect.",
            _policy_role(policy_file),
        )
    elif not token:
        logger.info("Callers on this machine have the role '%s'. Set another with --loopback-role.", role.value)


def _browser_address(host: str, port: int) -> str:
    """Return the address of the console for a browser on this machine.

    A wildcard bind has no address of its own, and the server does not take one in the Host header for a
    loopback name.
    """
    host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    return f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"


def serve(
    *,
    host: str = "127.0.0.1",
    port: int = 8000,
    offline: bool = False,
    dev: bool = False,
    open_browser: bool = True,
    reload: bool = False,
    security_headers: bool | None = None,
    auth_token_file: str | None = None,
    loopback_role: str | None = None,
    config_file: str | None = None,
    json_logs: bool = False,
    log_level: str | None = None,
) -> int:
    """Spawn uvicorn serving the Evidentia API + web UI.

    Returns the child process exit code. Errors raised before spawn (a
    missing uvicorn install is an ``ImportError``, an unknown loopback role,
    an unknown log level or another setting that cannot be right a ``ValueError``, an unknown mode of the
    evidence store an ``EvidenceStoreModeError``) are for the caller to
    translate into a friendly message.

    ``security_headers`` is True for the full set of response headers and
    False for none. ``None`` (default) asks for the full set on a non-loopback
    bind and otherwise leaves the choice to the server, which sends all but
    HSTS (see :mod:`evidentia_api.security_headers`).

    ``json_logs`` and ``log_level`` are for the log of the server process.
    Without them it follows the variables in
    :mod:`evidentia_api.server_log`, or writes text from ``info`` on.
    """
    # Verify uvicorn is importable before spawning — otherwise the
    # subprocess error message is opaque on Windows.
    try:
        import uvicorn  # noqa: F401
    except ImportError as e:
        raise ImportError(
            "uvicorn is not installed. Install the [gui] extra: "
            "`pip install 'evidentia[gui]'` or "
            "`uv tool install 'evidentia[gui]'`."
        ) from e

    # Here as well as in create_app: a refusal in the child process is a
    # traceback, and with --reload the parent would outlive it.
    role = resolve_loopback_role(loopback_role)
    check_settings()
    trusted_proxies()
    check_evidence_store_mode()
    resolve_log_settings(log_level)

    from evidentia_api.security_headers import SECURITY_HEADERS_ENV, should_enable_for_host

    if security_headers is None and should_enable_for_host(host):
        security_headers = True
        logger.info(
            "SECURITY: non-loopback bind detected; "
            "auto-enabling defense-in-depth security headers "
            "(--no-security-headers to suppress)."
        )

    # Environment plumbing: offline flag + dev mode + security-headers
    # flag + auth-token-file + loopback role + configuration file + log are
    # read by the server from env vars so they survive the subprocess boundary.
    env = os.environ.copy()
    if offline:
        env["EVIDENTIA_API_OFFLINE"] = "1"
    if dev:
        env["EVIDENTIA_API_DEV"] = "1"
    if security_headers is not None:
        env[SECURITY_HEADERS_ENV] = "1" if security_headers else "0"
    if auth_token_file:
        env["EVIDENTIA_API_AUTH_TOKEN_FILE"] = auth_token_file
    if config_file:
        env[CONFIG_FILE_ENV] = config_file
    env[LOOPBACK_ROLE_ENV] = role.value
    if json_logs:
        env[JSON_LOGS_ENV] = "1"
    if log_level is not None:
        env[LOG_LEVEL_ENV] = log_level

    # Read back from the child's environment, because both files can come from an inherited variable.
    _log_who_gets_in(
        host,
        role,
        token=bool(env.get("EVIDENTIA_API_AUTH_TOKEN_FILE", "").strip()),
        policy_file=env.get("EVIDENTIA_RBAC_POLICY_FILE", "").strip(),
    )

    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "evidentia_api.app:app",
        "--host",
        host,
        "--port",
        str(port),
    ]
    if reload:
        cmd.append("--reload")

    if open_browser and not reload:
        # Open browser slightly after spawn so the server has time to bind.
        import threading
        import webbrowser

        def _open() -> None:
            import time

            time.sleep(1.5)
            webbrowser.open(_browser_address(host, port))

        threading.Thread(target=_open, daemon=True).start()

    logger.info("Spawning: %s", " ".join(cmd))

    # Windows: CREATE_NEW_PROCESS_GROUP lets Ctrl+C in the parent terminate
    # the child cleanly without leaving a zombie on the port.
    popen_kwargs: dict[str, Any] = {"env": env}
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    proc = subprocess.Popen(cmd, **popen_kwargs)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        logger.info("Received Ctrl+C; shutting down uvicorn...")
        if sys.platform == "win32":
            import signal

            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            proc.terminate()
        return proc.wait()


def resolve_static_dir() -> Path:
    """Return the static-asset directory, for diagnostics."""
    from evidentia_api.app import STATIC_DIR

    return STATIC_DIR
