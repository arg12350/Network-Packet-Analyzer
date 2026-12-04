"""TShark discovery and local PCAPNG live-capture process management."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
import os
import re
import shutil
import signal
import subprocess
import time
from typing import Any, Optional
import weakref


@dataclass(frozen=True)
class CaptureInterface:
    index: str
    device: str
    label: str


@dataclass
class CaptureStart:
    file_path: Path
    started_at: datetime
    interface_label: str


def find_tshark() -> str | None:
    """Find TShark on PATH or in standard OS installation folders."""
    found = shutil.which("tshark") or (shutil.which("tshark.exe") if os.name == "nt" else None)
    if found:
        return str(Path(found).resolve())
    if os.name == "nt":
        candidates = []
        for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
            base = os.environ.get(env_name)
            if base:
                candidates.append(Path(base) / "Wireshark" / "tshark.exe")
        candidates.append(Path(os.environ.get("ProgramW6432", r"C:\Program Files")) / "Wireshark" / "tshark.exe")
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
    else:
        for candidate in (
            Path("/usr/bin/tshark"),
            Path("/usr/local/bin/tshark"),
            Path("/usr/sbin/tshark"),
            Path("/bin/tshark"),
        ):
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def find_capinfos() -> str | None:
    """Find capinfos for fast capture metadata/packet counting on Linux/Windows."""
    found = shutil.which("capinfos") or (shutil.which("capinfos.exe") if os.name == "nt" else None)
    if found:
        return str(Path(found).resolve())
    if os.name != "nt":
        for candidate in (Path("/usr/bin/capinfos"), Path("/usr/local/bin/capinfos")):
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return None


def _current_posix_username() -> str:
    """Return the effective POSIX username without relying on $USER."""
    try:
        import pwd

        return pwd.getpwuid(os.geteuid()).pw_name
    except (ImportError, KeyError, AttributeError):
        return os.environ.get("USER") or "your-user"


def _linux_wireshark_group_state() -> tuple[bool, bool, bool]:
    """Return (is_root, configured_in_group_db, active_in_process) on POSIX."""
    if os.name == "nt":
        return False, True, True
    try:
        is_root = os.geteuid() == 0
    except AttributeError:
        is_root = False
    if is_root:
        return True, True, True

    username = _current_posix_username()
    try:
        import grp

        wireshark_group = grp.getgrnam("wireshark")
        wireshark_gid = wireshark_group.gr_gid
        active_groups = set(os.getgroups())
        active_groups.add(os.getgid())
        active_in_process = wireshark_gid in active_groups

        if hasattr(os, "getgrouplist"):
            db_groups = set(os.getgrouplist(username, os.getgid()))
            configured_in_db = wireshark_gid in db_groups
        else:
            configured_in_db = os.getgid() == wireshark_gid or username in wireshark_group.gr_mem
    except (ImportError, KeyError, AttributeError, OSError):
        return False, False, False

    return False, configured_in_db, active_in_process


def has_active_wireshark_group() -> bool:
    """Return True when the running process can use wireshark-group capture rights."""
    if os.name == "nt":
        return True
    is_root, _, active_in_process = _linux_wireshark_group_state()
    return is_root or active_in_process


def linux_capture_permission_hint() -> str:
    """Return an actionable Parrot OS / Debian hint for non-root capture setup."""
    if os.name == "nt":
        return ""
    is_root, configured_in_db, active_in_process = _linux_wireshark_group_state()
    if is_root:
        return ""

    username = _current_posix_username()
    if not configured_in_db:
        return (
            f"Parrot OS / Linux note: user '{username}' is not in the 'wireshark' group. "
            f"Run: sudo dpkg-reconfigure wireshark-common (choose Yes) && "
            f"sudo usermod -aG wireshark {username}, then log out and log back in "
            f"(or restart this app with: sg wireshark -c './start_parrot.sh')."
        )
    if not active_in_process:
        return (
            f"Parrot OS / Linux note: user '{username}' is already in the 'wireshark' group "
            f"in /etc/group, but this running dashboard session has not picked up the group yet "
            f"(a plain 'newgrp wireshark' in another terminal or opening a new terminal without logging "
            f"out of the desktop does not update this process). Stop Streamlit (Ctrl+C) and restart "
            f"with './start_parrot.sh' or: sg wireshark -c './start_parrot.sh' (or log out and log back in)."
        )
    return (
        f"Parrot OS / Linux note: 'wireshark' group is active for '{username}', so confirm "
        f"/usr/bin/dumpcap has capture permissions/capabilities "
        f"(sudo dpkg-reconfigure wireshark-common -> Yes, and "
        f"sudo setcap cap_net_raw,cap_net_admin=eip /usr/bin/dumpcap) or check the selected interface."
    )


def get_tshark_version(tshark_path: str | None = None) -> str:
    executable = tshark_path or find_tshark()
    if not executable:
        raise FileNotFoundError("TShark was not found. Install Wireshark and include TShark in PATH.")
    result = subprocess.run([executable, "-v"], capture_output=True, text=True, timeout=10, check=False)
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "TShark version check failed.").strip())
    return (result.stdout or result.stderr).splitlines()[0].strip()


def list_interfaces(tshark_path: str | None = None) -> list[CaptureInterface]:
    executable = tshark_path or find_tshark()
    if not executable:
        raise FileNotFoundError("TShark was not found. Install Wireshark before starting live capture.")
    result = subprocess.run([executable, "-D"], capture_output=True, text=True, timeout=15, check=False)
    output = (result.stdout or "") + "\n" + (result.stderr or "")
    if result.returncode != 0 and not result.stdout.strip():
        raise RuntimeError(output.strip() or "TShark could not list capture interfaces.")

    interfaces: list[CaptureInterface] = []
    for line in result.stdout.splitlines():
        match = re.match(r"\s*(\d+)\.\s+(.+?)\s*$", line)
        if not match:
            continue
        index, tail = match.groups()
        # TShark commonly formats entries as \\Device\\NPF_{GUID} (Description).
        desc_match = re.match(r"(.*?)\s+\((.*)\)$", tail)
        if desc_match:
            device = desc_match.group(1).strip()
            description = desc_match.group(2).strip()
            label = f"{description}  [{device}]"
        else:
            device = tail.strip()
            label = device
        interfaces.append(CaptureInterface(index=index, device=device, label=label))

    if not interfaces:
        message = output.strip()
        if os.name == "nt" or "npcap" in message.lower():
            message += "\n\nWindows note: install or repair Npcap, then restart Windows and reopen this app."
        else:
            hint = linux_capture_permission_hint()
            if hint:
                message += f"\n\n{hint}"
        raise RuntimeError(message or "No capture interfaces were listed. Check capture drivers and permissions.")
    return interfaces


class CaptureManager:
    """Owns one TShark capture process for a Streamlit browser session."""

    def __init__(self, captures_dir: str | Path, tshark_path: str | None = None):
        self.captures_dir = Path(captures_dir).resolve()
        self.captures_dir.mkdir(parents=True, exist_ok=True)
        self.tshark_path = tshark_path or find_tshark()
        self.capinfos_path = find_capinfos()
        self.process: Optional[subprocess.Popen] = None
        self.capture_start: CaptureStart | None = None
        self.stopped_at: datetime | None = None
        self.log_path: Path | None = None
        self._log_handle = None
        self.last_error = ""
        self.last_packet_count: int | None = None
        self._cleanup_state: dict[str, Any] = {"process": None, "log_handle": None}
        self._finalizer = weakref.finalize(self, self._cleanup_resources, self._cleanup_state)

    @property
    def is_running(self) -> bool:
        if self.process is None:
            return False
        running = self.process.poll() is None
        if not running and self.capture_start is not None and self.stopped_at is None:
            # Reap a process that exited unexpectedly so the GUI can show its
            # final duration and the last TShark diagnostic instead of staying
            # in a stale RUNNING state.
            self.stopped_at = datetime.now().astimezone()
            self._cleanup_state["process"] = None
            self._close_log()
            detail = self._read_log()
            if detail:
                self.last_error = self._friendly_capture_error(detail)
        return running

    def start(self, interface: CaptureInterface, capture_filter: str = "") -> CaptureStart:
        if self.is_running:
            raise RuntimeError("A capture is already running. Stop it before starting another one.")
        if not self.tshark_path:
            raise FileNotFoundError("TShark was not found. Install Wireshark first.")

        stamp = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S_%f")
        self.capture_start = None
        self.stopped_at = None
        capture_path = self.captures_dir / f"capture_{stamp}.pcapng"
        self.log_path = self.captures_dir / f"capture_{stamp}.log"
        command = [self.tshark_path, "-i", interface.device, "-w", str(capture_path), "-F", "pcapng"]
        if capture_filter.strip():
            command.extend(["-f", capture_filter.strip()])

        self._log_handle = self.log_path.open("w", encoding="utf-8", errors="replace")
        self._cleanup_state["log_handle"] = self._log_handle
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": self._log_handle,
            "shell": False,
        }
        if os.name == "nt":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            popen_kwargs["startupinfo"] = startupinfo
        else:
            # Put tshark and its dumpcap child into an isolated session so
            # Streamlit terminal signals do not interfere with capture control.
            popen_kwargs["start_new_session"] = True

        try:
            self.process = subprocess.Popen(command, **popen_kwargs)
            self._cleanup_state["process"] = self.process
        except OSError as exc:
            self._close_log()
            raise RuntimeError(f"Could not start TShark: {exc}") from exc

        time.sleep(0.7)
        if self.process.poll() is not None:
            return_code = self.process.returncode
            self._close_log()
            detail = self._read_log()
            self.last_error = self._friendly_capture_error(detail)
            raise RuntimeError(f"TShark exited before capture started (code {return_code}). {self.last_error}")

        self.capture_start = CaptureStart(capture_path, datetime.now().astimezone(), interface.label)
        self.stopped_at = None
        self.last_error = ""
        self.last_packet_count = None
        return self.capture_start

    def stop(self) -> Path | None:
        if self.process is None:
            return self.capture_start.file_path if self.capture_start else None
        process = self.process
        if process.poll() is None:
            try:
                if os.name == "nt":
                    process.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    process.send_signal(signal.SIGINT)
                process.wait(timeout=8)
            except Exception:
                try:
                    if os.name != "nt":
                        os.killpg(process.pid, signal.SIGTERM)
                    else:
                        process.terminate()
                    process.wait(timeout=5)
                except Exception:
                    try:
                        if os.name != "nt":
                            os.killpg(process.pid, signal.SIGKILL)
                        else:
                            process.kill()
                        process.wait(timeout=3)
                    except Exception:
                        pass
        self.stopped_at = datetime.now().astimezone()
        self._cleanup_state["process"] = None
        self._close_log()
        detail = self._read_log()
        self.last_error = self._friendly_capture_error(detail) if detail else ""
        if process.returncode not in (0, None) and not self.last_error:
            self.last_error = f"TShark ended with exit code {process.returncode}. Review the capture log."
        return self.capture_start.file_path if self.capture_start else None

    def elapsed_seconds(self) -> float:
        if not self.capture_start:
            return 0.0
        end = self.stopped_at or datetime.now().astimezone()
        return max(0.0, (end - self.capture_start.started_at).total_seconds())

    def refresh_live_packet_count(self, timeout: float = 3.0) -> int | None:
        """Best-effort count by inspecting the active PCAPNG file.

        Uses capinfos when available for fast header scanning, falling back to
        tshark without name resolution (-n). Returns the last known count (or
        None) if the file cannot be read concurrently while being written.
        """
        if not self.capture_start or not self.capture_start.file_path.exists():
            return None
        file_arg = str(self.capture_start.file_path)
        if self.capinfos_path:
            try:
                cap_res = subprocess.run(
                    [self.capinfos_path, "-c", "-M", file_arg],
                    capture_output=True, text=True, timeout=timeout, check=False,
                )
                if cap_res.returncode == 0:
                    match = re.search(r"Number of packets:\s*(\d+)", cap_res.stdout)
                    if match:
                        count = int(match.group(1))
                        self.last_packet_count = count
                        return count
            except (subprocess.TimeoutExpired, OSError, ValueError):
                pass
        if not self.tshark_path:
            return self.last_packet_count
        try:
            result = subprocess.run(
                [self.tshark_path, "-n", "-r", file_arg, "-T", "fields", "-e", "frame.number"],
                capture_output=True, text=True, timeout=timeout, check=False,
            )
            stderr_lower = (result.stderr or "").lower()
            if result.returncode == 0 or (result.stdout and "cut short" in stderr_lower):
                count = sum(1 for line in result.stdout.splitlines() if line.strip())
                self.last_packet_count = count
                return count
        except (subprocess.TimeoutExpired, OSError):
            pass
        return self.last_packet_count

    def _close_log(self) -> None:
        if self._log_handle:
            try:
                self._log_handle.flush()
                self._log_handle.close()
            except Exception:
                pass
            self._log_handle = None
            self._cleanup_state["log_handle"] = None

    def _read_log(self) -> str:
        if not self.log_path or not self.log_path.exists():
            return ""
        try:
            return self.log_path.read_text(encoding="utf-8", errors="replace")[-6000:]
        except OSError:
            return ""

    @staticmethod
    def _friendly_capture_error(message: str) -> str:
        raw_detail = " ".join(message.strip().splitlines())[-400:]
        lower = message.lower()
        if "permission" in lower or "access is denied" in lower or "not permitted" in lower or "dumpcap" in lower or "cap_net" in lower:
            if os.name == "nt":
                return "Capture permission was denied. Close Wireshark, install/repair Npcap, and try launching VS Code/Streamlit with appropriate Windows permissions."
            hint = linux_capture_permission_hint()
            base = f"Capture permission was denied for dumpcap/TShark. {hint}".strip()
            return f"{base} (TShark output: {raw_detail})" if raw_detail else base
        if "npcap" in lower or "npf" in lower or "driver" in lower or "no interfaces" in lower or "can't open" in lower or "cannot open" in lower or "no such device" in lower:
            if os.name == "nt":
                return "TShark could not open the selected adapter. Check that Npcap is installed and the interface is enabled."
            return f"TShark could not open the selected interface. Verify the interface is up (`ip link`) and your user has dumpcap capture permissions. (TShark output: {raw_detail})" if raw_detail else "TShark could not open the selected interface. Verify the interface is up (`ip link`) and your user has dumpcap capture permissions."
        return message.strip()[-1200:]

    @staticmethod
    def _cleanup_resources(state: dict[str, Any]) -> None:
        process = state.get("process")
        if process is not None and process.poll() is None:
            try:
                if os.name == "nt":
                    process.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    process.send_signal(signal.SIGINT)
                process.wait(timeout=3)
            except Exception:
                try:
                    if os.name != "nt":
                        os.killpg(process.pid, signal.SIGKILL)
                    else:
                        process.kill()
                except Exception:
                    pass
        state["process"] = None
        log_handle = state.get("log_handle")
        if log_handle is not None:
            try:
                log_handle.close()
            except Exception:
                pass
            state["log_handle"] = None

    def close(self) -> None:
        if self.is_running:
            self.stop()
        else:
            self._close_log()
