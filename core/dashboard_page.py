"""The separate browser dashboard.

SysHealth writes dashboard.html into its data folder whenever a result or an action is saved. The page's
design comes from a template: dashboard_template.html in the data folder if the user put one there,
otherwise the one bundled in assets/. So the dashboard's design can change without a new SysHealth version.
The page is read-only and works offline (no external files).
"""
from __future__ import annotations

import json
import os
import platform
import sys
import threading
import time
from typing import Optional

from .platform_utils import app_data_dir
from .version import VERSION

TEMPLATE_NAME = "dashboard_template.html"
OUTPUT_NAME = "dashboard.html"
MARKER = "/*__SYSHEALTH_DATA__*/null"
HISTORY_DAYS = 14
HISTORY_MAX = 40
_lock = threading.Lock()


def _bundled(*parts: str) -> str:
    """A file shipped with SysHealth, from source or inside the built program."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, *parts)


def output_path() -> str:
    return os.path.join(app_data_dir(), OUTPUT_NAME)


def template_path() -> str:
    """The user's own template in the data folder wins over the bundled one."""
    own = os.path.join(app_data_dir(), TEMPLATE_NAME)
    return own if os.path.isfile(own) else _bundled("assets", TEMPLATE_NAME)


def _data() -> dict:
    from . import state  # imported here: state calls this module after saving
    history = [{k: h.get(k) for k in ("time", "category", "action", "detail", "item_count") if h.get(k)}
               for h in state.read_history(days=HISTORY_DAYS)[-HISTORY_MAX:]]
    st = state.load()
    try:  # the maintenance schedule, worked out now so it is never out of date
        from . import maintenance
        tasks = maintenance.schedule()
        st["maintenance"] = dict(st.get("maintenance") or {}, data={"tasks": [
            {"id": t.id, "title": t.title, "every_days": t.every_days, "status": t.status, "note": t.note,
             "last": t.last.strftime("%Y-%m-%d %H:%M") if t.last else None} for t in tasks]})
    except Exception:
        pass
    return {"generated": time.strftime("%Y-%m-%d %H:%M"), "version": VERSION, "computer": platform.node(),
            "state": st, "history": history}


def write() -> Optional[str]:
    """Write dashboard.html from the template and the latest results. Returns its path, or None if the
    template is missing or has no data marker."""
    with _lock:
        try:
            with open(template_path(), "r", encoding="utf-8") as fh:
                template = fh.read()
        except OSError:
            return None
        if MARKER not in template:
            return None
        payload = json.dumps(_data(), ensure_ascii=False, default=str).replace("</", "<\\/")
        html = template.replace(MARKER, payload, 1)
        out = output_path()
        tmp = out + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(html)
        os.replace(tmp, out)
        return out


def write_quietly() -> None:
    """Called after every saved result or action: a dashboard problem must never break a feature."""
    try:
        write()
    except Exception:
        pass
