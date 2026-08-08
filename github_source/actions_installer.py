from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any
from urllib import error, request
from urllib.parse import urlparse

from github_source.repository import is_github_repository_url


class GitHubActionsInstallError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


_WORKFLOW_PATH = ".github/workflows/quantumshield.yml"
_API_VERSION = "2022-11-28"


def parse_github_repository_url(url: str) -> tuple[str, str]:
    if not is_github_repository_url(url):
        raise ValueError(
            "Only public HTTPS GitHub repository URLs are supported, "
            "for example: https://github.com/owner/repository"
        )

    parsed = urlparse(url.strip())
    if parsed.hostname != "github.com":
        raise ValueError(
            "Only https://github.com/OWNER/REPOSITORY URLs are supported."
        )

    parts = [segment for segment in parsed.path.split("/") if segment]
    if len(parts) != 2:
        raise ValueError(
            "Only https://github.com/OWNER/REPOSITORY URLs are supported."
        )

    owner, repo = parts[0], parts[1]
    if not owner or not repo:
        raise ValueError(
            "Only https://github.com/OWNER/REPOSITORY URLs are supported."
        )

    return owner, repo


def _workflow_content() -> str:
    workflow_path = (
        Path(__file__).resolve().parents[1] / ".github" / "workflows" / "quantumshield.yml"
    )
    if not workflow_path.exists():
        raise GitHubActionsInstallError("QuantumShield workflow template was not found.")
    return workflow_path.read_text(encoding="utf-8")


def _build_request(url: str, token: str, method: str = "GET", payload: dict[str, Any] | None = None) -> request.Request:
    data = None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": _API_VERSION,
    }
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    return request.Request(url, method=method, data=data, headers=headers)


def _request_json(url: str, token: str, method: str = "GET", payload: dict[str, Any] | None = None) -> Any:
    req = _build_request(url, token, method=method, payload=payload)
    try:
        with request.urlopen(req, timeout=20) as response:
            body = response.read().decode("utf-8")
    except error.HTTPError as exc:
        raise GitHubActionsInstallError(
            _http_error_message(exc.code),
            status_code=exc.code,
        ) from exc
    except error.URLError as exc:
        raise GitHubActionsInstallError("Network failure while contacting GitHub.") from exc
    except OSError as exc:
        raise GitHubActionsInstallError("Network failure while contacting GitHub.") from exc

    if not body:
        return {}

    return json.loads(body)


def _http_error_message(status_code: int) -> str:
    if status_code == 401:
        return "Invalid or expired GitHub token."
    if status_code == 403:
        return "GitHub token does not have sufficient repository permissions."
    if status_code == 404:
        return "Repository does not exist or token cannot access it."
    if status_code == 409:
        return "Repository changed during the operation."
    if status_code == 422:
        return "GitHub rejected the file creation."
    return "GitHub CI installation failed."


def install_quantumshield_workflow(
    repository_url: str,
    token: str,
    workflow_content: str,
) -> dict[str, Any]:
    if not isinstance(token, str) or not token.strip():
        raise GitHubActionsInstallError("GitHub CI installation requires GITHUB_TOKEN.")

    owner, repo = parse_github_repository_url(repository_url)
    api_url = f"https://api.github.com/repos/{owner}/{repo}"

    repository_metadata = _request_json(api_url, token)
    default_branch = repository_metadata.get("default_branch") or "main"

    workflow_path = _WORKFLOW_PATH
    workflow_url = f"{api_url}/contents/{workflow_path}"

    try:
        _request_json(workflow_url, token)
    except GitHubActionsInstallError as exc:
        if exc.status_code != 404:
            raise
    else:
        return {
            "status": "ALREADY_INSTALLED",
            "workflow_path": workflow_path,
            "repository_url": repository_url,
        }

    payload = {
        "message": "Add QuantumShield CI/CD workflow",
        "content": base64.b64encode(workflow_content.encode("utf-8")).decode("ascii"),
        "branch": default_branch,
    }

    _request_json(workflow_url, token, method="PUT", payload=payload)

    return {
        "status": "INSTALLED",
        "workflow_path": workflow_path,
        "repository_url": repository_url,
        "commit": "Add QuantumShield CI/CD workflow",
    }
