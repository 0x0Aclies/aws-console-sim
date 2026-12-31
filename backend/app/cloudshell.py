"""Isolated CloudShell WebSocket PTY handler.

Uses Python pty + isolated temp HOME directory and synthetic AWS credentials ONLY.
Never exposes or reads host ~/.aws/credentials or ~/.aws/config.
When CLOUDSHELL_CONTAINER is configured (Docker Compose), runs bash inside that container.
"""
from __future__ import annotations

import asyncio
import fcntl
import json
import os
import pty
import re
import shutil
import signal
import struct
import tempfile
import termios
from typing import Any

from botocore.exceptions import ClientError
from fastapi import WebSocket, WebSocketDisconnect

from .config import SUPPORTED_REGIONS, settings
from .db import get_conn
from .iam_collector import is_session_expired
from .moto_client import boto_client

_SAFE_REGION_SET = {r["code"] for r in SUPPORTED_REGIONS}


def _is_origin_allowed(origin: str | None) -> bool:
    """Validate WebSocket Origin dynamically against settings.allowed_origins (fail-closed)."""
    if not origin or "*" in origin:
        return False
    return origin in settings.allowed_origins


_SAFE_ARN_RE = re.compile(
    r"arn:aws:(iam|sts)::[0-9]{12}:(root|user/[A-Za-z0-9_+=,.@\-/]+|role/[A-Za-z0-9_+=,.@\-/]+|assumed-role/[A-Za-z0-9_+=,.@\-/]+)\Z"
)
_NO_KEY = "NO_KEY_CONFIGURED"


def _resolve_shell_env(principal_arn: str, region: str) -> tuple[dict[str, str], str, list[str]]:
    access_key = _NO_KEY
    secret_key = _NO_KEY
    session_token = ""
    warnings: list[str] = []

    if principal_arn == settings.root_arn:
        access_key = settings.access_key
        secret_key = settings.secret_key
    elif ":assumed-role/" in principal_arn:
        with get_conn() as conn:
            rows = conn.execute(
                "SELECT access_key_id, secret_access_key, session_token, expiration FROM sts_sessions "
                "WHERE assumed_role_arn = ? ORDER BY created_at DESC LIMIT 10",
                (principal_arn,),
            ).fetchall()
        active_row = next((r for r in rows if not is_session_expired(r["expiration"])), None)
        if active_row:
            access_key = active_row["access_key_id"]
            secret_key = active_row["secret_access_key"]
            session_token = active_row["session_token"]
        else:
            warnings.append(
                f"WARNING: No active STS session found for {principal_arn}. "
                "Re-assume this role via Switch Role / STS or switch to AccountRoot."
            )
    elif ":user/" in principal_arn:
        uname = principal_arn.split(":user/", 1)[1].split("/")[-1]
        active_key_id: str | None = None
        try:
            keys = boto_client("iam").list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
            active_key_id = next((k["AccessKeyId"] for k in keys if k.get("Status") == "Active"), None)
        except ClientError:
            active_key_id = None
        if active_key_id:
            warnings.append(
                f"WARNING: Active access key {active_key_id} exists for IAM user '{uname}', "
                "but secret keys cannot be retrieved after creation (not escalated to Root). "
                "Export AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY manually, create a new key under "
                "IAM -> Users -> Security Credentials, or switch to AccountRoot."
            )
        else:
            warnings.append(
                f"WARNING: No active access key configured for IAM user '{uname}' (not escalated to Root). "
                "Create an access key under IAM -> Users -> Security Credentials or switch to AccountRoot."
            )
    elif ":role/" in principal_arn:
        warnings.append(
            f"WARNING: Direct IAM Role '{principal_arn}' has no session credentials (not escalated to Root). "
            "Assume this role via Switch Role / STS or switch to AccountRoot."
        )
    else:
        warnings.append(
            f"WARNING: Unrecognized principal '{principal_arn}' (not escalated to Root). "
            "Switch to AccountRoot or assume a valid role."
        )

    safe_home = tempfile.mkdtemp(prefix="sim-cloudshell-")
    env = {
        "PATH": os.getenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "TERM": "xterm-256color",
        "HOME": safe_home,
        "USER": "cloudshell-user",
        "PS1": r"\[\033[1;32m\][cloudshell \[\033[1;34m\]" + region + r"\[\033[1;32m\]]\$\[\033[0m\] ",
        "AWS_ENDPOINT_URL": settings.public_endpoint_url,
        "AWS_ACCESS_KEY_ID": access_key,
        "AWS_SECRET_ACCESS_KEY": secret_key,
        "AWS_DEFAULT_REGION": region,
        "AWS_REGION": region,
        "AWS_CONFIG_FILE": "/dev/null",
        "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
        "AWS_PAGER": "",
        "SIM_PRINCIPAL_ARN": principal_arn,
    }
    if session_token:
        env["AWS_SESSION_TOKEN"] = session_token
    return env, safe_home, warnings


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    clamped_rows = max(1, min(rows, 500))
    clamped_cols = max(1, min(cols, 500))
    try:
        winsize = struct.pack("HHHH", clamped_rows, clamped_cols, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass


async def handle_cloudshell_ws(websocket: WebSocket) -> None:
    # Validate Origin strictly BEFORE accepting the WebSocket upgrade
    origin = websocket.headers.get("origin")
    if not _is_origin_allowed(origin):
        await websocket.close(code=1008)
        return

    raw_principal = websocket.query_params.get("principal") or settings.root_arn
    if not _SAFE_ARN_RE.fullmatch(raw_principal):
        await websocket.close(code=1008)
        return
    principal_arn = raw_principal

    await websocket.accept()
    raw_region = websocket.query_params.get("region") or settings.default_region
    region = raw_region if raw_region in _SAFE_REGION_SET else settings.default_region

    safe_home: str | None = None
    master_fd: int | None = None
    slave_fd: int | None = None
    proc: asyncio.subprocess.Process | None = None
    loop = asyncio.get_running_loop()
    reader_added = False

    try:
        env, safe_home, warnings = _resolve_shell_env(principal_arn, region)
        master_fd, slave_fd = pty.openpty()
        _set_winsize(slave_fd, 24, 100)

        banner_lines = [
            "\x1b[1;36mAWS CloudShell (Local Simulator — Isolated Sandbox)\x1b[0m",
            f"Account:   {settings.account_id}",
            f"Principal: {principal_arn}",
            f"Region:    {region}",
            f"Endpoint:  {settings.public_endpoint_url}",
            "Creds:     Synthetic only (host ~/.aws is NEVER mounted)",
            "Try:       aws s3 ls | aws sts get-caller-identity | aws iam list-users",
        ]
        if warnings:
            banner_lines.append("")
            for w in warnings:
                banner_lines.append(f"\x1b[1;33m{w}\x1b[0m")
        banner = "\r\n".join(banner_lines) + "\r\n\r\n"

        container = settings.cloudshell_docker_container
        use_docker = bool(container and shutil.which("docker"))

        if use_docker:
            cmd = [
                "docker",
                "exec",
                "-it",
                "-e",
                f"AWS_ENDPOINT_URL={env['AWS_ENDPOINT_URL']}",
                "-e",
                f"AWS_ACCESS_KEY_ID={env['AWS_ACCESS_KEY_ID']}",
                "-e",
                f"AWS_SECRET_ACCESS_KEY={env['AWS_SECRET_ACCESS_KEY']}",
                "-e",
                f"AWS_DEFAULT_REGION={region}",
                "-e",
                "AWS_CONFIG_FILE=/dev/null",
                "-e",
                "AWS_SHARED_CREDENTIALS_FILE=/dev/null",
                "-e",
                "AWS_PAGER=",
                "-e",
                f"SIM_PRINCIPAL_ARN={principal_arn}",
                container,
                "/bin/bash",
                "--norc",
                "-i",
            ]
            if "AWS_SESSION_TOKEN" in env:
                cmd[3:3] = ["-e", f"AWS_SESSION_TOKEN={env['AWS_SESSION_TOKEN']}"]
        else:
            cmd = ["/bin/bash", "--norc", "--noprofile", "-i"]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env if not use_docker else None,
            cwd=safe_home if not use_docker else None,
            start_new_session=True,
        )
        os.close(slave_fd)
        slave_fd = None

        await websocket.send_text(banner)

        read_queue: asyncio.Queue[bytes | None] = asyncio.Queue()

        def _on_readable() -> None:
            if master_fd is None:
                read_queue.put_nowait(None)
                return
            try:
                data = os.read(master_fd, 4096)
                if not data:
                    read_queue.put_nowait(None)
                else:
                    read_queue.put_nowait(data)
            except OSError:
                read_queue.put_nowait(None)

        loop.add_reader(master_fd, _on_readable)
        reader_added = True

        async def _pty_to_ws() -> None:
            while True:
                data = await read_queue.get()
                if data is None:
                    break
                try:
                    await websocket.send_text(data.decode("utf-8", errors="replace"))
                except Exception:
                    break

        async def _ws_to_pty() -> None:
            while True:
                try:
                    msg = await websocket.receive_text()
                except WebSocketDisconnect:
                    break
                except Exception:
                    break
                # Support JSON resize messages without ever writing them into the PTY
                if msg.startswith('{"type":'):
                    try:
                        parsed: dict[str, Any] = json.loads(msg)
                        if isinstance(parsed, dict) and parsed.get("type") == "resize":
                            try:
                                rows = max(1, min(int(parsed.get("rows", 24)), 500))
                                cols = max(1, min(int(parsed.get("cols", 100)), 500))
                                if master_fd is not None:
                                    _set_winsize(master_fd, rows, cols)
                            except (TypeError, ValueError):
                                pass
                            continue
                    except json.JSONDecodeError:
                        pass
                if master_fd is None:
                    break
                try:
                    os.write(master_fd, msg.encode("utf-8"))
                except OSError:
                    break

        tasks = [
            asyncio.create_task(_pty_to_ws()),
            asyncio.create_task(_ws_to_pty()),
        ]
        _done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
    finally:
        if slave_fd is not None:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        if reader_added and master_fd is not None:
            try:
                loop.remove_reader(master_fd)
            except Exception:
                pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except OSError:
                pass
        if proc is not None and proc.returncode is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
        if safe_home:
            shutil.rmtree(safe_home, ignore_errors=True)
