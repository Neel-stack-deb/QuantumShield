from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse


class GitHubRepositoryError(RuntimeError):
    """Raised when a public GitHub repository cannot be acquired safely."""


_GITHUB_HOSTS = {"github.com", "www.github.com"}
_REPO_RE = re.compile(r"^/[^/]+/[^/]+/?$")


def is_github_repository_url(value: str) -> bool:
    """Return True only for HTTPS GitHub repository URLs."""
    if not isinstance(value, str):
        return False

    value = value.strip()
    if not value:
        return False

    parsed = urlparse(value)

    if parsed.scheme != "https":
        return False

    if parsed.hostname not in _GITHUB_HOSTS:
        return False

    if not _REPO_RE.fullmatch(parsed.path):
        return False

    if parsed.query or parsed.fragment:
        return False

    return True


def clone_public_repository(
    url: str,
    *,
    timeout: int = 60,
) -> tuple[Path, tempfile.TemporaryDirectory]:
    """
    Clone a public GitHub repository into an isolated temporary directory.

    The returned TemporaryDirectory must remain alive while the caller scans
    the repository. The caller is responsible for calling cleanup().
    """
    if not is_github_repository_url(url):
        raise GitHubRepositoryError(
            "Only public HTTPS GitHub repository URLs are supported, "
            "for example: https://github.com/owner/repository"
        )

    temp_dir = tempfile.TemporaryDirectory(prefix="quantumshield-github-")
    destination = Path(temp_dir.name) / "repo"

    command = [
        "git", "clone",
        "--depth", "1",
        "--single-branch",
        "--no-tags",
        url.strip(),
        str(destination),
    ]

    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        temp_dir.cleanup()
        raise GitHubRepositoryError(
            "Git is required for GitHub scanning but was not found on PATH."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        temp_dir.cleanup()
        raise GitHubRepositoryError(
            f"GitHub repository clone timed out after {timeout} seconds."
        ) from exc
    except OSError as exc:
        temp_dir.cleanup()
        raise GitHubRepositoryError(f"Unable to start git clone: {exc}") from exc

    if completed.returncode != 0:
        message = (completed.stderr or completed.stdout or "").strip()
        temp_dir.cleanup()
        if len(message) > 500:
            message = message[-500:]
        raise GitHubRepositoryError(
            f"GitHub repository clone failed: {message or 'unknown git error'}"
        )

    if not destination.is_dir():
        temp_dir.cleanup()
        raise GitHubRepositoryError(
            "Git clone completed but the repository directory was not created."
        )

    return destination, temp_dir
