"""
Safety Guards & Protected Paths Blocklist for Real File Erasure (SIH Module 2).

Defines rigorous defense-in-depth safety boundaries preventing accidental or
malicious destruction of operating system files, user profiles, browser data,
and the ForensicVault project codebase itself.
"""

import os
import sys
from pathlib import Path
from typing import Optional, Union

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _safe_resolve(path: Union[str, Path]) -> Optional[Path]:
    """Safely resolve a path without throwing unhandled OS exceptions."""
    try:
        p = Path(path).expanduser().resolve()
        return p
    except Exception:
        return None


def get_protected_paths() -> list[tuple[Path, str]]:
    """
    Returns a comprehensive list of (Path, description) tuples representing
    system-critical and project directories that must NEVER be erased.
    """
    protected: list[tuple[Path, str]] = []

    # 1. ForensicVault Repository Root and all subdirectories
    proj_resolved = _safe_resolve(PROJECT_ROOT)
    if proj_resolved:
        protected.append((proj_resolved, "ForensicVault Project Codebase & Workspace"))

    # 2. Active Python Runtime and Virtual Environment
    py_exec = _safe_resolve(sys.executable)
    if py_exec:
        protected.append((py_exec.parent, "Active Python Runtime Directory"))
        # Check virtual environment root
        if hasattr(sys, "base_prefix") and sys.prefix != sys.base_prefix:
            venv_path = _safe_resolve(sys.prefix)
            if venv_path:
                protected.append((venv_path, "Active Virtual Environment"))

    # 3. User Sensitive Credential & Config Directories
    home_dir = _safe_resolve(Path.home())
    if home_dir:
        # Protect sensitive user credential directories
        for dot_dir in [".ssh", ".aws", ".gnupg", ".azure", ".kube"]:
            dot_path = _safe_resolve(home_dir / dot_dir)
            if dot_path:
                protected.append((dot_path, f"User Sensitive Configuration ({dot_dir})"))

    # 4. Windows Operating System Roots
    if os.name == "nt":
        # SystemRoot (e.g. C:\Windows)
        sys_root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
        p_sys_root = _safe_resolve(sys_root)
        if p_sys_root:
            protected.append((p_sys_root, "Windows Operating System Root (SystemRoot)"))

        # Program Files and Program Data
        for env_var, label in [
            ("ProgramFiles", "Program Files Directory"),
            ("ProgramFiles(x86)", "Program Files (x86) Directory"),
            ("ProgramData", "ProgramData System Directory"),
        ]:
            val = os.environ.get(env_var)
            if val:
                p_val = _safe_resolve(val)
                if p_val:
                    protected.append((p_val, label))

        # Windows AppData / System Application trees
        for env_var, label in [
            ("APPDATA", "Roaming User AppData System Folder"),
            ("LOCALAPPDATA", "Local User AppData System Folder"),
        ]:
            val = os.environ.get(env_var)
            if val:
                p_val = _safe_resolve(val)
                if p_val:
                    protected.append((p_val, label))

        # Browser profiles (common locations)
        local_app = os.environ.get("LOCALAPPDATA")
        app_roam = os.environ.get("APPDATA")
        if local_app:
            chrome_path = _safe_resolve(Path(local_app) / "Google" / "Chrome")
            if chrome_path:
                protected.append((chrome_path, "Google Chrome Browser User Data"))
            edge_path = _safe_resolve(Path(local_app) / "Microsoft" / "Edge")
            if edge_path:
                protected.append((edge_path, "Microsoft Edge Browser User Data"))
            brave_path = _safe_resolve(Path(local_app) / "BraveSoftware" / "Brave-Browser")
            if brave_path:
                protected.append((brave_path, "Brave Browser User Data"))
        if app_roam:
            firefox_path = _safe_resolve(Path(app_roam) / "Mozilla" / "Firefox")
            if firefox_path:
                protected.append((firefox_path, "Mozilla Firefox Browser Profile"))

    # 5. Unix / Linux / macOS System Roots
    unix_roots = [
        "/bin", "/sbin", "/usr", "/etc", "/lib", "/lib64",
        "/boot", "/dev", "/proc", "/sys", "/System", "/Library",
        "/Applications", "/var"
    ]
    for r in unix_roots:
        p_unix = _safe_resolve(r)
        if p_unix and p_unix.exists():
            protected.append((p_unix, f"Unix/macOS System Root ({r})"))

    return protected


def is_subpath_or_equal(target: Path, parent: Path) -> bool:
    """
    Determines whether `target` matches `parent` or is a subpath located
    inside `parent`. Normalizes paths and handles Windows case-insensitivity.
    """
    try:
        t_res = target.resolve()
        p_res = parent.resolve()

        # Exact match
        if t_res == p_res:
            return True

        if os.name == "nt":
            t_str = str(t_res).lower()
            p_str = str(p_res).lower()
            # If parent is a drive root like 'c:\', ensure separator
            if not p_str.endswith(("\\", "/")):
                p_str += "\\"
            return t_str == p_str.rstrip("\\") or t_str.startswith(p_str)
        else:
            return p_res in t_res.parents
    except Exception:
        return False


def validate_safe_erasure_target(file_path: Union[str, Path]) -> tuple[bool, int, str, Optional[Path]]:
    """
    Validates that a user-specified path is safe to erase.

    Returns:
        (is_valid: bool, http_status_code: int, detail_message: str, resolved_path: Optional[Path])
    """
    path_str = str(file_path).strip()
    if not path_str:
        return False, 400, "File path cannot be empty.", None

    try:
        target = Path(path_str).expanduser().resolve()
    except Exception as exc:
        return False, 400, f"Invalid file path syntax: {str(exc)}", None

    # 1. Existence check (clean HTTP 404)
    if not target.exists():
        return False, 404, f"File not found at the specified path: {path_str}", None

    # 2. Regular file check (directories cannot be deleted via single-file erase)
    if not target.is_file():
        return (
            False,
            400,
            f"Target path '{path_str}' is a directory, not a regular file. Directory tree erasure must not be run via single-file purge.",
            target,
        )

    # 3. Blocklist evaluation
    protected_paths = get_protected_paths()
    for protected_path, reason in protected_paths:
        if is_subpath_or_equal(target, protected_path):
            return (
                False,
                403,
                f"PROTECTED PATH VIOLATION: '{path_str}' is inside or matches protected location '{protected_path}' ({reason}). Deletion is strictly blocked for system safety.",
                target,
            )

    return True, 200, "OK", target
