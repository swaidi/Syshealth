"""Shared structures for health checks and repair actions."""
from __future__ import annotations

import subprocess
import threading
from dataclasses import dataclass, field
from typing import Callable, Optional

from .platform_utils import IS_WINDOWS, AuthCancelled, NeedsAdmin, is_admin, run_stream, wrap_privileged

LogFn = Optional[Callable[[str], None]]

OK, WARN, FAIL, INFO = "OK", "WARN", "FAIL", "INFO"


@dataclass
class Check:
    name: str
    status: str
    detail: str
    fix_id: Optional[str] = None
    accepted: bool = False  # a review item the user chose to keep as it is ("accepted risk")


@dataclass
class Fix:
    id: str
    title: str
    description: str
    commands: list[list[str]] = field(default_factory=list)
    admin: bool = False
    reboot: bool = False
    stdin: Optional[str] = None
    python_fn: Optional[Callable[[LogFn, Optional[threading.Event]], None]] = None
    # Name of the check this tool repairs. The tool is listed only while that check needs attention,
    # so tools for checks that are already OK do not clutter the list. None: a general tool, always listed.
    for_check: Optional[str] = None
    guide: bool = False  # True: shows steps or opens settings; changes nothing by itself

    def preview(self) -> str:
        if self.python_fn:
            return "(built-in action)"
        return "\n".join(subprocess.list2cmdline(c) for c in self.commands)


def _report_rc(rc: int, log: LogFn, privileged: bool) -> None:
    """Log how a command ended. A closed password window stops the action instead of passing silently."""
    if privileged and rc == 126:
        raise AuthCancelled("The administrator password window was closed. Nothing was changed.")
    if not log:
        return
    if rc == 0:
        log("Exit code: 0 (done)")
    elif privileged and rc == 127:
        log("Exit code: 127 - authorization failed, or a program the action needs is not installed "
            "(see the lines above).")
    else:
        log(f"Exit code: {rc} - the command reported a problem (see the lines above).")


def execute_fix(fix: Fix, log: LogFn, cancel: Optional[threading.Event]) -> None:
    if fix.python_fn:
        fix.python_fn(log, cancel)
        return
    elevated = is_admin()
    if IS_WINDOWS:
        if fix.admin and not elevated:
            raise NeedsAdmin(fix.title)
        for cmd in fix.commands:
            if log:
                log(f"> {subprocess.list2cmdline(cmd)}")
            rc, _ = run_stream(cmd, log, cancel, stdin_text=fix.stdin)
            _report_rc(rc, log, False)
        return
    if fix.admin and not elevated:
        cmd = wrap_privileged(fix.commands)
        if log:
            log(f"> {' '.join(cmd)}  (you will be asked for your password)")
        rc, _ = run_stream(cmd, log, cancel, stdin_text=fix.stdin)
        _report_rc(rc, log, True)
        return
    for cmd in fix.commands:
        if log:
            log(f"> {' '.join(cmd)}")
        rc, _ = run_stream(cmd, log, cancel, stdin_text=fix.stdin)
        _report_rc(rc, log, False)
