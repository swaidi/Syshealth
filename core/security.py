"""Security posture checks with a 0-100 score and hardening actions."""
from __future__ import annotations

import glob
import os
import re
import shutil
from typing import Optional

from . import firewall
from . import settings as settings_store
from .checks import FAIL, INFO, OK, WARN, Check, Fix
from .platform_utils import IS_WINDOWS, find_cmd, is_admin, open_url_or_file, ps_json, run_cmd, win_system_exe

ACCEPTED_KEY = "accepted_risks"
ACCEPTED_NOTE = " Accepted risk: you chose to keep this as it is."


# --------------------------------------------------------------------------- accepted risks
def accepted_risks() -> set[str]:
    value = settings_store.get(ACCEPTED_KEY, [])
    return set(value) if isinstance(value, list) else set()


def set_accepted(name: str, accept: bool) -> None:
    """Remember (or forget) that a review item is an accepted risk. Problems can never be accepted."""
    names = accepted_risks()
    (names.add if accept else names.discard)(name)
    settings_store.set_value(ACCEPTED_KEY, sorted(names))


def _apply_accepted(checks: list[Check]) -> None:
    names = accepted_risks()
    for c in checks:
        if c.status == WARN and c.name in names:
            c.status, c.accepted, c.fix_id = OK, True, None
            c.detail = c.detail.rstrip() + ACCEPTED_NOTE

WEIGHTS = {OK: 1.0, WARN: 0.5, FAIL: 0.0}


def score(checks: list[Check]) -> int:
    rated = [c for c in checks if c.status in WEIGHTS]
    if not rated:
        return 0
    return round(100 * sum(WEIGHTS[c.status] for c in rated) / len(rated))


def _reg(hive_name: str, path: str, value: str):
    import winreg
    hive = winreg.HKEY_LOCAL_MACHINE if hive_name == "HKLM" else winreg.HKEY_CURRENT_USER
    try:
        with winreg.OpenKey(hive, path) as k:
            return winreg.QueryValueEx(k, value)[0]
    except OSError:
        return None


ADMIN_NOTE = "Run as administrator to check this."


def _windows_checks() -> list[Check]:
    checks: list[Check] = []
    script = r"""
$r = [ordered]@{}
try { $r.SecureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $r.SecureBoot = $null }
try { $t = Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop
      $r.Tpm = [bool]$t; $r.TpmOn = [bool]$t.IsEnabled_InitialValue; $r.TpmVer = "$($t.SpecVersion)".Split(',')[0] }
catch { $r.Tpm = $null }
try { $v = Get-CimInstance -Namespace root\cimv2\Security\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume `
      -Filter "DriveLetter='$env:SystemDrive'" -ErrorAction Stop; $r.BitLocker = [int]$v.ProtectionStatus }
catch { $r.BitLocker = $null }
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($mp) { $r.RealTime = $mp.RealTimeProtectionEnabled; $r.Tamper = $mp.IsTamperProtected; $r.SigAge = $mp.AntivirusSignatureAge
           $r.Mode = "$($mp.AMRunningMode)" }
$r.AV = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue |
          ForEach-Object { "$($_.displayName)" })
$r.FirewallOff = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled } | ForEach-Object { "$($_.Name)" })
try { $r.SMB1 = [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } catch { $r.SMB1 = $null }
try { $r.PartStyle = "$((Get-Disk -Number (Get-Partition -DriveLetter $env:SystemDrive[0] -ErrorAction Stop).DiskNumber -ErrorAction Stop).PartitionStyle)" } catch { $r.PartStyle = $null }
$r.Home = [bool]((Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption -match 'Home')
$g = Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { "$($_.SID)" -like '*-501' }
$r.Guest = if ($g) { [bool]$g.Enabled } else { $null }
[pscustomobject]$r
"""
    rows = ps_json(script)
    r = rows[0] if rows else {}

    # Antivirus. On company laptops another antivirus (for example CrowdStrike Falcon) is often the main
    # protection and Microsoft Defender stands by in passive mode: that is protected, not "off".
    av = r.get("AV") or []
    av = [av] if isinstance(av, str) else list(av)
    others = list(dict.fromkeys(a for a in av if a and "defender" not in a.lower()))  # some register twice
    passive = "passive" in str(r.get("Mode") or "").lower()
    if not r.get("RealTime") and others:
        checks.append(Check("Antivirus", OK, f"Protected by {', '.join(others)}" +
                            (" (Microsoft Defender in passive mode)." if passive else ".")))
    elif r.get("RealTime") is None:
        checks.append(Check("Antivirus", WARN, "Microsoft Defender status unavailable (another antivirus may be "
                            "active).", "open_defender"))
    elif r.get("RealTime"):
        age = r.get("SigAge") or 0
        checks.append(Check("Antivirus", OK if age <= 3 else WARN, f"Real-time protection on; signatures {age} "
                            "day(s) old."))
    else:
        checks.append(Check("Antivirus", FAIL, "Defender real-time protection is off.", "open_defender"))
    if r.get("Tamper") is not None:
        checks.append(Check("Tamper protection", OK if r["Tamper"] else WARN,
                            "On." if r["Tamper"] else "Off: malware could switch off Defender.", "open_defender"))

    checks.append(firewall.check())

    lua = _reg("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    prompt = _reg("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin")
    if lua == 0:
        checks.append(Check("User Account Control", FAIL, "UAC is disabled.", "enable_uac"))
    elif prompt == 0:
        checks.append(Check("User Account Control", WARN, "UAC elevates without asking.", "enable_uac"))
    else:
        checks.append(Check("User Account Control", OK, "Enabled."))

    bl = r.get("BitLocker")
    enc_fix = "open_device_encryption" if r.get("Home") else "open_bitlocker"
    if bl is None:
        checks.append(Check("Drive encryption (BitLocker)", INFO, ADMIN_NOTE if not is_admin() else
                            "BitLocker is not available on this edition of Windows; use Device encryption if "
                            "your computer supports it.", enc_fix))
    else:
        checks.append(Check("Drive encryption (BitLocker)", OK if bl == 1 else WARN,
                            "System drive is encrypted." if bl == 1 else
                            "System drive is not encrypted; a lost laptop exposes your files.",
                            None if bl == 1 else enc_fix))

    sb = r.get("SecureBoot")
    if sb is None:
        checks.append(Check("Secure Boot", INFO, ADMIN_NOTE if not is_admin() else
                            "Not supported: the computer starts in legacy BIOS mode."))
    elif sb:
        checks.append(Check("Secure Boot", OK, "On."))
    else:
        style = r.get("PartStyle") or ""
        ready = style.upper() == "GPT"
        checks.append(Check("Secure Boot", WARN, "Off. " + (
            "Ready to turn on in the firmware (UEFI) settings." if ready else
            f"Not ready: the system disk uses {style or 'an unknown'} partitioning; Secure Boot needs GPT."),
            "secureboot_guide"))
    tpm = r.get("Tpm")
    checks.append(Check("TPM security chip", INFO if tpm is None else (OK if r.get("TpmOn") else WARN),
                        ADMIN_NOTE if tpm is None else (f"Present, version {r.get('TpmVer') or '?'}." if r.get("TpmOn")
                                                        else "Present but disabled.")))

    smb = r.get("SMB1")
    if smb is not None:
        checks.append(Check("SMBv1 file sharing", FAIL if smb else OK,
                            "Enabled: an outdated protocol used by ransomware such as WannaCry." if smb else "Disabled.",
                            "disable_smb1" if smb else None))
    rdp = _reg("HKLM", r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    checks.append(Check("Remote Desktop", WARN if rdp == 0 else OK,
                        "Enabled: the computer accepts remote logins." if rdp == 0 else "Disabled.",
                        "disable_rdp" if rdp == 0 else None))
    ra = _reg("HKLM", r"SYSTEM\CurrentControlSet\Control\Remote Assistance", "fAllowToGetHelp")
    checks.append(Check("Remote Assistance", WARN if ra == 1 else OK, "Enabled." if ra == 1 else "Disabled.",
                        "disable_ra" if ra == 1 else None))
    auto = _reg("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon")
    checks.append(Check("Automatic sign-in", FAIL if str(auto) == "1" else OK,
                        "Windows signs in without a password." if str(auto) == "1" else "Disabled.",
                        "disable_autologon" if str(auto) == "1" else None))
    guest = r.get("Guest")
    if guest is not None:
        checks.append(Check("Guest account", WARN if guest else OK, "Enabled." if guest else "Disabled.",
                            "disable_guest" if guest else None))
    ss = _reg("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableSmartScreen")
    ss2 = _reg("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled")
    off_ss = ss == 0 or (isinstance(ss2, str) and ss2.lower() == "off")
    checks.append(Check("SmartScreen", WARN if off_ss else OK, "Off: downloaded apps are not checked." if off_ss
                        else "On.", "open_defender" if off_ss else None))
    return checks


def _linux_secure_boot() -> Optional[bool]:
    """True/False when known; None on a computer that starts in legacy BIOS mode."""
    if not os.path.isdir("/sys/firmware/efi"):
        return None
    if find_cmd("mokutil"):
        out = run_cmd([find_cmd("mokutil"), "--sb-state"], timeout=15)[1].lower()
        if "enabled" in out:
            return True
        if "disabled" in out:
            return False
    for path in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            return bool(data) and data[-1] == 1
        except OSError:
            continue
    return False


def secure_boot_readiness() -> tuple[bool, list[str]]:
    """Linux: whether turning Secure Boot on is likely to keep the computer starting. Returns (ready, notes)."""
    notes, ready = [], True
    if not os.path.isdir("/sys/firmware/efi"):
        return False, ["The computer starts in legacy BIOS mode; Secure Boot needs UEFI mode."]
    if shutil.which("dpkg-query"):
        rc, out = run_cmd(["dpkg-query", "-W", "-f=${Status}", "shim-signed"], timeout=15)
        if "install ok installed" in out:
            notes.append("Signed boot loader (shim-signed) is installed.")
        else:
            ready = False
            notes.append("The signed boot loader (shim-signed) is not installed; install it first: "
                         "sudo apt install shim-signed")
    if find_cmd("dkms"):
        rc, out = run_cmd([find_cmd("dkms"), "status"], timeout=30)
        mods = sorted({line.split(",")[0].split("/")[0].strip() for line in out.splitlines()
                       if "installed" in line})
        if mods:
            ready = False
            notes.append(f"Extra kernel drivers ({', '.join(mods)}) are not signed for Secure Boot; they would stop "
                         "loading (for example graphics or VirtualBox) unless you enroll a signing key (MOK).")
    return ready, notes


def _screen_lock() -> Optional[Check]:
    desktop = (os.environ.get("XDG_CURRENT_DESKTOP") or "").lower()
    if "kde" in desktop:
        path = os.path.expanduser("~/.config/kscreenlockerrc")
        autolock = True
        try:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if re.search(r"^\s*Autolock\s*=\s*false", text, re.M | re.I):
                autolock = False
        except OSError:
            pass
        return Check("Screen lock", OK if autolock else WARN, "Locks automatically when idle." if autolock else
                     "Does not lock when idle: anyone at the laptop can use your session.",
                     None if autolock else "enable_screen_lock")
    if shutil.which("gsettings") and ("gnome" in desktop or "unity" in desktop or "cinnamon" in desktop):
        out = run_cmd(["gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled"], timeout=10)[1].strip()
        if out in ("true", "false"):
            on = out == "true"
            return Check("Screen lock", OK if on else WARN, "Locks automatically when idle." if on else
                         "Does not lock when idle: anyone at the laptop can use your session.",
                         None if on else "enable_screen_lock")
    return None


def _pending_security_updates() -> Optional[Check]:
    if not shutil.which("apt"):
        return None
    rc, out = run_cmd(["apt", "list", "--upgradable"], timeout=60)
    pkgs = [line.split("/")[0] for line in out.splitlines() if "/" in line and "-security" in line.split(" ")[0]]
    if not pkgs:
        return Check("Security updates", OK, "No security updates waiting (as of the last package list refresh).")
    return Check("Security updates", WARN, f"{len(pkgs)} security update(s) waiting: {', '.join(pkgs[:5])}"
                 + (" …" if len(pkgs) > 5 else ""), "install_security_updates")


def _listening_ports() -> Optional[Check]:
    ss = find_cmd("ss")
    if not ss:
        return None
    rc, out = run_cmd([ss, "-H", "-tuln"], timeout=15)
    if rc != 0:
        return None
    ports = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        addr, _, port = parts[4].rpartition(":")
        addr = addr.strip("[]").split("%")[0]
        if addr.startswith("127.") or addr in ("::1", "localhost") or "%lo" in parts[4]:
            continue
        ports.add(f"{port}/{parts[0]}")
    if not ports:
        return Check("Open network ports", OK, "No programs accept connections from other computers.")
    listed = sorted(ports, key=lambda p: (int(p.split("/")[0]) if p.split("/")[0].isdigit() else 0, p))
    return Check("Open network ports", INFO, f"Accepting connections from other computers on: {', '.join(listed[:8])}"
                 + (" …" if len(listed) > 8 else "") + ". A firewall blocks these from outside unless allowed.")


def _linux_checks() -> list[Check]:
    checks: list[Check] = [firewall.check()]
    rc, out = run_cmd(["lsblk", "-o", "TYPE", "-n"])
    enc = "crypt" in out
    checks.append(Check("Disk encryption", OK if enc else WARN,
                        "Encrypted volumes found (LUKS)." if enc else "No encrypted volumes; a lost laptop exposes "
                        "your files.", None if enc else "protect_files"))
    sb = _linux_secure_boot()
    if sb is None:
        checks.append(Check("Secure Boot", INFO, "Not supported: the computer starts in legacy BIOS mode."))
    elif sb:
        checks.append(Check("Secure Boot", OK, "On."))
    else:
        ready, notes = secure_boot_readiness()
        checks.append(Check("Secure Boot", WARN, "Off. " + ("Ready to turn on in the firmware (UEFI) settings."
                            if ready else "Not ready yet: " + " ".join(n for n in notes if "installed." not in n)),
                            "secureboot_guide"))
    if shutil.which("apt-get"):
        auto = False
        try:
            with open("/etc/apt/apt.conf.d/20auto-upgrades", encoding="utf-8") as fh:
                auto = 'Unattended-Upgrade "1"' in fh.read()
        except OSError:
            pass
        checks.append(Check("Automatic security updates", OK if auto else WARN,
                            "Enabled (unattended-upgrades)." if auto else "Not enabled.",
                            None if auto else "enable_auto_updates"))
    for extra in (_pending_security_updates(), _screen_lock()):
        if extra:
            checks.append(extra)
    ssh_active = any(run_cmd(["systemctl", "is-active", s])[1].strip() == "active" for s in ("ssh", "sshd")) \
        if shutil.which("systemctl") else False
    if ssh_active:
        cfg = ""
        try:
            with open("/etc/ssh/sshd_config", encoding="utf-8") as fh:
                cfg = fh.read()
        except OSError:
            pass
        root = re.search(r"^\s*PermitRootLogin\s+yes", cfg, re.M)
        pw = not re.search(r"^\s*PasswordAuthentication\s+no", cfg, re.M)
        detail = "SSH server is running" + ("; root login allowed" if root else "") + \
                 ("; password login allowed" if pw else "") + "."
        checks.append(Check("SSH server", FAIL if root else WARN, detail, "disable_ssh"))
    else:
        checks.append(Check("SSH server", OK, "Not running."))
    ports = _listening_ports()
    if ports:
        checks.append(ports)
    rc, out = run_cmd(["sh", "-c", "getent group sudo wheel"])
    users = sorted({u for line in out.splitlines() for u in line.split(":")[-1].split(",") if u})
    checks.append(Check("Administrator accounts", INFO, ", ".join(users) or "None found."))
    return checks


def _open_bitlocker(log, cancel) -> None:
    import subprocess
    subprocess.Popen(["control.exe", "/name", "Microsoft.BitLockerDriveEncryption"])
    if log:
        log("Opened BitLocker Drive Encryption. Click 'Turn on BitLocker' for the system drive. The wizard makes "
            "you save the recovery key first: save it to a USB drive or your Microsoft account, not on drive C:.")


def _open_device_encryption(log, cancel) -> None:
    open_url_or_file("ms-settings:deviceencryption")
    if log:
        log("Opened Settings > Privacy & security > Device encryption. If the page is missing, this computer does "
            "not support Device encryption on Windows Home; BitLocker needs Windows Pro.")


def _secure_boot_guide(log, cancel) -> None:
    if not log:
        return
    if IS_WINDOWS:
        rows = ps_json("$r=[ordered]@{}; try { $r.SB = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch "
                       "{ $r.SB = $null }; try { $r.Style = \"$((Get-Disk -Number (Get-Partition -DriveLetter "
                       "$env:SystemDrive[0]).DiskNumber).PartitionStyle)\" } catch {}; try { $r.BL = [int](Get-"
                       "BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus } catch "
                       "{ $r.BL = $null }; [pscustomobject]$r")
        r = rows[0] if rows else {}
        log("Secure Boot readiness:")
        log(f"  - Start mode: {'UEFI' if r.get('SB') is not None else 'legacy BIOS or unknown (needs admin)'}")
        log(f"  - System disk partitioning: {r.get('Style') or 'unknown'} (GPT is required)")
        log(f"  - BitLocker: {'on - it will be paused for one restart' if r.get('BL') == 1 else 'off'}")
        log("Steps: run 'Restart into firmware settings', open the Security or Boot tab, set Secure Boot to "
            "Enabled, then save and exit (usually F10).")
        return
    ready, notes = secure_boot_readiness()
    log("Secure Boot readiness: " + ("READY" if ready else "NOT READY"))
    for n in notes:
        log("  - " + n)
    if ready:
        log("Steps: run 'Restart into firmware settings', open the Security or Boot tab, set Secure Boot to "
            "Enabled, then save and exit (usually F10). If Linux does not start afterwards, turn Secure Boot "
            "off again the same way.")
    else:
        log("Fix the items above first, or keep Secure Boot off and use 'Mark as accepted risk'.")


def _protect_files_guide(log, cancel) -> None:
    if not log:
        return
    log("Encrypting the whole disk of an installed Linux system needs a reinstall, so it is not offered as a "
        "one-click fix. The practical step is an encrypted folder (vault) for your work files:")
    vault = False
    if shutil.which("dpkg-query"):
        vault = "install ok installed" in run_cmd(["dpkg-query", "-W", "-f=${Status}", "plasma-vault"], 15)[1]
    if vault:
        log("  - Plasma Vault is installed: click the vault (lock) icon in the system tray > Create a New Vault, "
            "then keep sensitive files inside it. It is locked when you sign out.")
    elif find_cmd("gocryptfs"):
        log("  - gocryptfs is installed. In a terminal: mkdir -p ~/Vault.enc ~/Vault && gocryptfs -init ~/Vault.enc"
            " && gocryptfs ~/Vault.enc ~/Vault   (unlock later with the last command; lock with: fusermount -u "
            "~/Vault)")
    else:
        log("  - Run 'Install gocryptfs (encrypted folders)', then run this guide again for the steps.")
    try:
        with open("/proc/swaps", encoding="utf-8") as fh:
            swaps = [l.split()[0] for l in fh.read().splitlines()[1:] if l.strip()]
    except OSError:
        swaps = []
    plain = [s for s in swaps if "zram" not in s and "/dm-" not in s and "mapper" not in s]
    if plain:
        log(f"  - Note: swap ({', '.join(plain)}) is not encrypted, so parts of open files can be written to disk.")
    log("If the laptop never leaves home, you can also keep things as they are and use 'Mark as accepted risk'.")


def _enable_screen_lock(log, cancel) -> None:
    desktop = (os.environ.get("XDG_CURRENT_DESKTOP") or "").lower()
    if "kde" in desktop:
        tool = shutil.which("kwriteconfig6") or shutil.which("kwriteconfig5")
        if not tool:
            raise RuntimeError("kwriteconfig was not found. Turn it on in System Settings > Screen Locking.")
        run_cmd([tool, "--file", "kscreenlockerrc", "--group", "Daemon", "--key", "Autolock", "true"], timeout=15)
    else:
        run_cmd(["gsettings", "set", "org.gnome.desktop.screensaver", "lock-enabled", "true"], timeout=15)
    if log:
        log("Automatic screen lock turned on.")


def run_checks(log=None) -> list[Check]:
    """Security checks. The score is shown in the page's score panel (security.score), not as a table row."""
    checks = _windows_checks() if IS_WINDOWS else _linux_checks()
    _apply_accepted(checks)
    return checks


def get_fixes() -> dict[str, Fix]:
    fixes: list[Fix] = []
    if IS_WINDOWS:
        reg = win_system_exe("reg.exe")
        sysp = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        bl_off = ("try { if ((Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus "
                  "-eq 'On') { Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 | Out-Null; "
                  "Write-Output 'BitLocker paused for one restart.' } } catch {}")
        fixes += [
            firewall.fix(),
            Fix("secureboot_guide", "Secure Boot: readiness check and steps", "Checks whether Secure Boot can be "
                "turned on safely and shows the steps. Changes nothing.", python_fn=_secure_boot_guide,
                for_check="Secure Boot", guide=True),
            Fix("firmware_setup", "Restart into firmware settings", "Restarts the computer straight into the UEFI "
                "firmware settings, where Secure Boot is turned on. BitLocker is paused for that one restart so "
                "it does not ask for the recovery key. Save your work first.",
                [["powershell", "-NoProfile", "-Command", bl_off],
                 [win_system_exe("shutdown.exe"), "/r", "/fw", "/t", "15"]], admin=True, reboot=True,
                for_check="Secure Boot"),
            Fix("open_device_encryption", "Turn on Device encryption (Windows Home)", "Opens Device encryption in "
                "Settings. Windows saves the recovery key to your Microsoft account.",
                python_fn=_open_device_encryption, for_check="Drive encryption (BitLocker)", guide=True),
            Fix("enable_uac", "Turn on User Account Control", "Restores the standard UAC prompt.",
                [[reg, "add", sysp, "/v", "EnableLUA", "/t", "REG_DWORD", "/d", "1", "/f"],
                 [reg, "add", sysp, "/v", "ConsentPromptBehaviorAdmin", "/t", "REG_DWORD", "/d", "5", "/f"]],
                admin=True, reboot=True, for_check="User Account Control"),
            Fix("disable_smb1", "Turn off SMBv1", "Disables the outdated SMBv1 file-sharing protocol.",
                [["powershell", "-NoProfile", "-Command", "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"]],
                admin=True, for_check="SMBv1 file sharing"),
            Fix("disable_rdp", "Turn off Remote Desktop", "Stops the computer from accepting remote logins.",
                [[reg, "add", r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server", "/v", "fDenyTSConnections",
                  "/t", "REG_DWORD", "/d", "1", "/f"]], admin=True, for_check="Remote Desktop"),
            Fix("disable_ra", "Turn off Remote Assistance", "Disables unsolicited remote help invitations.",
                [[reg, "add", r"HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance", "/v", "fAllowToGetHelp",
                  "/t", "REG_DWORD", "/d", "0", "/f"]], admin=True, for_check="Remote Assistance"),
            Fix("disable_autologon", "Turn off automatic sign-in", "Requires a password at sign-in.",
                [[reg, "add", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "/v", "AutoAdminLogon",
                  "/t", "REG_SZ", "/d", "0", "/f"]], admin=True, for_check="Automatic sign-in"),
            Fix("disable_guest", "Disable the Guest account", "Turns off the built-in Guest account.",
                [["powershell", "-NoProfile", "-Command",
                  "Get-LocalUser | Where-Object { \"$($_.SID)\" -like '*-501' } | Disable-LocalUser"]], admin=True,
                for_check="Guest account"),
            Fix("open_bitlocker", "Turn on BitLocker (Windows Pro)", "Opens BitLocker Drive Encryption. Its wizard "
                "makes you save the recovery key before encrypting; keep the key off drive C:.",
                python_fn=_open_bitlocker, for_check="Drive encryption (BitLocker)", guide=True),
            Fix("open_defender", "Open Windows Security", "Opens Windows Security to review protection settings.",
                python_fn=lambda log, c: open_url_or_file("windowsdefender:")),
        ]
    else:
        from .linux_tools import install_commands
        try:
            gocrypt = install_commands(["gocryptfs"])
        except RuntimeError:
            gocrypt = []
        fixes += [
            firewall.fix(),
            Fix("enable_auto_updates", "Enable automatic security updates", "Installs and enables unattended-upgrades.",
                [["apt-get", "install", "-y", "unattended-upgrades"],
                 ["dpkg-reconfigure", "-f", "noninteractive", "unattended-upgrades"]], admin=True,
                for_check="Automatic security updates"),
            Fix("install_security_updates", "Install waiting security updates", "Installs the security updates "
                "that are waiting (unattended-upgrade).", [["unattended-upgrade", "-v"]] if find_cmd(
                    "unattended-upgrade") else [["sh", "-c", "apt-get update && apt-get upgrade -y"]], admin=True,
                for_check="Security updates"),
            Fix("enable_screen_lock", "Turn on automatic screen lock", "Locks your session when the laptop is idle.",
                python_fn=_enable_screen_lock, for_check="Screen lock"),
            Fix("disable_ssh", "Stop and disable the SSH server", "Stops remote SSH logins to this computer.",
                [["sh", "-c", "systemctl disable --now ssh 2>/dev/null || systemctl disable --now sshd"]],
                admin=True, for_check="SSH server"),
            Fix("secureboot_guide", "Secure Boot: readiness check and steps", "Checks whether Secure Boot can be "
                "turned on without stopping Linux from starting, and shows the steps. Changes nothing.",
                python_fn=_secure_boot_guide, for_check="Secure Boot", guide=True),
            Fix("firmware_setup", "Restart into firmware settings", "Restarts the computer straight into the UEFI "
                "firmware settings, where Secure Boot is turned on. Save your work first.",
                [["systemctl", "reboot", "--firmware-setup"]], reboot=True, for_check="Secure Boot"),
            Fix("protect_files", "Protect sensitive files (encrypted folder)", "Explains the options and the steps "
                "for an encrypted folder. Changes nothing.", python_fn=_protect_files_guide,
                for_check="Disk encryption", guide=True),
        ]
        if gocrypt and not find_cmd("gocryptfs"):
            fixes.append(Fix("install_gocryptfs", "Install gocryptfs (encrypted folders)", "Installs gocryptfs, "
                             "which keeps a folder encrypted on disk.", gocrypt, admin=True,
                             for_check="Disk encryption"))
    return {f.id: f for f in fixes}
