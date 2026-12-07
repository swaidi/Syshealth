"""Firewall status and the repair tool that turns it on, shared by the Security and Network pages so both
report the same result with the same severity."""
from __future__ import annotations

import shutil
from dataclasses import dataclass

from .checks import FAIL, INFO, OK, Check, Fix
from .platform_utils import IS_WINDOWS, find_cmd, ps_json, run_cmd, win_system_exe

FIX_ID = "enable_firewall"


@dataclass
class Status:
    active: list[str]          # names of active firewalls
    installed: bool            # Linux: ufw (or firewalld) is installed
    off_profiles: list[str]    # Windows: profiles where Windows Firewall is off
    third_party: list[str]     # Windows: other firewall products registered in Windows Security
    known: bool = True         # False: the status could not be read


def _ufw_enabled() -> bool:
    """UFW is on when its settings say ENABLED=yes and its service has not failed. Read without
    administrator rights: 'ufw status' needs root, and as a normal user it fails, which looked like 'off'."""
    try:
        with open("/etc/ufw/ufw.conf", encoding="utf-8") as fh:
            enabled = any(line.strip().replace(" ", "").lower() == "enabled=yes" for line in fh)
    except OSError:
        return False
    if not enabled:
        return False
    # 'ufw enable' loads the rules itself and the ufw service reloads them at every start; only a failed
    # service means the rules could not be loaded.
    if shutil.which("systemctl"):
        return run_cmd(["systemctl", "is-active", "ufw"], timeout=10)[1].strip() != "failed"
    return True


def status() -> Status:
    if IS_WINDOWS:
        script = (
            "$r = [ordered]@{}; "
            "$p = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue); $r.Count = $p.Count; "
            "$r.Off = @($p | Where-Object { -not $_.Enabled } | ForEach-Object { \"$($_.Name)\" }); "
            "$r.Other = @(Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName FirewallProduct "
            "-ErrorAction SilentlyContinue | ForEach-Object { \"$($_.displayName)\" }); [pscustomobject]$r")
        rows = ps_json(script)
        r = rows[0] if rows else {}
        off = r.get("Off") or []
        other = r.get("Other") or []
        off = [off] if isinstance(off, str) else list(off)
        other = [other] if isinstance(other, str) else list(other)
        other = [o for o in other if o and "windows" not in o.lower()]
        if not r.get("Count"):  # no answer, or no profiles read: unknown, never "on"
            return Status([], True, [], other, known=False)
        return Status(["Windows Firewall"] if not off else [], True, off, other)
    active = []
    ufw = find_cmd("ufw")
    if ufw and _ufw_enabled():
        active.append("ufw")
    if shutil.which("systemctl") and run_cmd(["systemctl", "is-active", "firewalld"], timeout=10)[1].strip() == "active":
        active.append("firewalld")
    return Status(active, bool(ufw or find_cmd("firewall-cmd")), [], [])


def check() -> Check:
    """One firewall check used by every page."""
    s = status()
    if IS_WINDOWS:
        if not s.known:
            if s.third_party:
                return Check("Firewall", OK, f"Protected by {', '.join(s.third_party)}.")
            return Check("Firewall", INFO, "Could not read the firewall status. Check it in Windows Security > "
                         "Firewall & network protection.")
        if not s.off_profiles:
            return Check("Firewall", OK, "Windows Firewall is on for all profiles.")
        if s.third_party:
            return Check("Firewall", OK, f"Protected by {', '.join(s.third_party)} "
                         f"(Windows Firewall is off for: {', '.join(s.off_profiles)}).")
        return Check("Firewall", FAIL, f"Windows Firewall is off for: {', '.join(s.off_profiles)}.", FIX_ID)
    if s.active:
        return Check("Firewall", OK, f"Active: {', '.join(s.active)}.")
    if not s.installed:
        return Check("Firewall", FAIL, "No firewall is installed. Use 'Install and turn on the firewall (UFW)'.",
                     FIX_ID)
    return Check("Firewall", FAIL, "A firewall is installed but turned off.", FIX_ID)


def fix() -> Fix:
    """Turn the firewall on; on Linux, install UFW first when it is missing."""
    if IS_WINDOWS:
        return Fix(FIX_ID, "Turn on Windows Firewall", "Turns Windows Firewall on for the Domain, Private and "
                   "Public profiles.", [[win_system_exe("netsh.exe"), "advfirewall", "set", "allprofiles", "state",
                                         "on"]], admin=True, for_check="Firewall")
    ufw = find_cmd("ufw")
    if not ufw and find_cmd("firewall-cmd"):
        return Fix(FIX_ID, "Turn on the firewall (firewalld)", "Starts firewalld and turns it on at every start.",
                   [["systemctl", "enable", "--now", "firewalld"]], admin=True, for_check="Firewall")
    ufw = ufw or "/usr/sbin/ufw"
    enable = [[ufw, "default", "deny", "incoming"], [ufw, "default", "allow", "outgoing"], [ufw, "--force", "enable"]]
    if find_cmd("ufw"):
        return Fix(FIX_ID, "Turn on the firewall (UFW)", "Blocks unrequested incoming connections and allows "
                   "outgoing ones (browsing, updates and apps keep working). Stays on after a restart.",
                   enable, admin=True, for_check="Firewall")
    from .linux_tools import install_commands
    try:
        install = install_commands(["ufw"])
    except RuntimeError:
        install = []
    return Fix(FIX_ID, "Install and turn on the firewall (UFW)", "UFW is not installed. Installs it, then blocks "
               "unrequested incoming connections and allows outgoing ones (browsing, updates and apps keep "
               "working). Stays on after a restart.", install + enable, admin=True, for_check="Firewall")
