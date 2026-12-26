"""Read-only GitHub App client with strict redirect, token, and rate-limit handling."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urljoin, urlparse

import httpx
import jwt

COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ALLOWED_DOWNLOAD_HOSTS = frozenset({"api.github.com", "github.com", "codeload.github.com"})
ALLOWED_DOWNLOAD_SUFFIX = ".githubusercontent.com"
MAX_DOWNLOAD_BYTES = 10 * 1024 * 1024
MAX_REDIRECTS = 3


class GitHubConfigError(Exception):
    """GitHub App integration is not configured on this server."""


class GitHubUnavailableError(Exception):
    """GitHub API outage, network error, or rate limit; retry later without using attempts."""


class GitHubAccessError(Exception):
    """Missing access, invalid token/code, or forbidden repository/installation."""


class GitHubArchiveTooLargeError(Exception):
    """Repository archive exceeded the maximum allowed scan download size."""


@dataclass(frozen=True)
class GitHubConfig:
    app_id: str
    private_key: str
    app_slug: str
    client_id: str
    client_secret: str
    webhook_secret: str
    oauth_redirect_uri: str
    api_base: str = "https://api.github.com"
    oauth_token_url: str = "https://github.com/login/oauth/access_token"
    oauth_authorize_url: str = "https://github.com/login/oauth/authorize"


def load_github_config() -> GitHubConfig:
    return GitHubConfig(
        app_id=os.getenv("GITHUB_APP_ID", "").strip(),
        private_key=os.getenv("GITHUB_APP_PRIVATE_KEY", "").replace("\\n", "\n").strip(),
        app_slug=os.getenv("GITHUB_APP_SLUG", "").strip(),
        client_id=os.getenv("GITHUB_CLIENT_ID", "").strip(),
        client_secret=os.getenv("GITHUB_CLIENT_SECRET", "").strip(),
        webhook_secret=os.getenv("GITHUB_WEBHOOK_SECRET", "").strip(),
        oauth_redirect_uri=os.getenv("GITHUB_OAUTH_REDIRECT_URI", "").strip(),
        api_base=os.getenv("GITHUB_API_BASE", "https://api.github.com").rstrip("/"),
    )


def verify_webhook_signature(raw_body: bytes, signature_header: str | None, secret: str) -> bool:
    """Verify GitHub X-Hub-Signature-256 against the exact raw request body bytes."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def is_allowed_github_download_url(url: str) -> bool:
    """Allow HTTPS redirects only to official GitHub download hosts."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower().rstrip(".")
    if host in ALLOWED_DOWNLOAD_HOSTS:
        return True
    return host.endswith(ALLOWED_DOWNLOAD_SUFFIX)


def _is_rate_limit(response: httpx.Response) -> bool:
    if response.status_code == 429:
        return True
    if response.status_code == 403 and response.headers.get("x-ratelimit-remaining") == "0":
        return True
    return False


def _raise_for_github_status(response: httpx.Response, context: str) -> None:
    if 200 <= response.status_code < 300:
        return
    if _is_rate_limit(response) or response.status_code >= 500:
        raise GitHubUnavailableError(f"GitHub temporarily unavailable during {context} (HTTP {response.status_code}).")
    if response.status_code in (401, 403, 404):
        raise GitHubAccessError(f"GitHub denied access during {context} (HTTP {response.status_code}).")
    raise GitHubAccessError(f"GitHub request failed during {context} (HTTP {response.status_code}).")


def build_app_jwt(config: GitHubConfig) -> str:
    if not config.app_id or not config.private_key:
        raise GitHubConfigError("GitHub App credentials are not configured.")
    now = int(time.time())
    payload = {"iat": now - 60, "exp": now + 540, "iss": config.app_id}
    return jwt.encode(payload, config.private_key, algorithm="RS256")


def _api_headers(token: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _client(timeout: float = 20.0) -> httpx.Client:
    return httpx.Client(timeout=timeout, follow_redirects=False)


def create_installation_token(installation_id: int, config: GitHubConfig) -> str:
    """Mint a short-lived read-only installation token strictly in memory."""
    app_jwt = build_app_jwt(config)
    url = f"{config.api_base}/app/installations/{installation_id}/access_tokens"
    try:
        with _client() as client:
            response = client.post(
                url,
                headers=_api_headers(app_jwt),
                json={"permissions": {"contents": "read", "metadata": "read"}},
            )
    except httpx.HTTPError as exc:
        raise GitHubUnavailableError("GitHub API is unreachable.") from exc
    _raise_for_github_status(response, "installation token creation")
    token = response.json().get("token")
    if not isinstance(token, str) or not token:
        raise GitHubAccessError("GitHub did not return an installation access token.")
    return token


def exchange_oauth_code(code: str, config: GitHubConfig) -> str:
    """Exchange a GitHub OAuth code for a user access token strictly in memory."""
    if not config.client_id or not config.client_secret:
        raise GitHubConfigError("GitHub OAuth credentials are not configured.")
    try:
        with _client() as client:
            response = client.post(
                config.oauth_token_url,
                headers={"Accept": "application/json"},
                json={
                    "client_id": config.client_id,
                    "client_secret": config.client_secret,
                    "code": code,
                    "redirect_uri": config.oauth_redirect_uri or None,
                },
            )
    except httpx.HTTPError as exc:
        raise GitHubUnavailableError("GitHub OAuth endpoint is unreachable.") from exc
    _raise_for_github_status(response, "OAuth code exchange")
    token = response.json().get("access_token")
    if not isinstance(token, str) or not token:
        raise GitHubAccessError("Invalid or expired GitHub OAuth code.")
    return token


def get_authenticated_user(user_token: str, config: GitHubConfig) -> dict:
    """Return the GitHub user profile for the given OAuth user token."""
    try:
        with _client() as client:
            response = client.get(
                f"{config.api_base}/user",
                headers=_api_headers(user_token),
            )
    except httpx.HTTPError as exc:
        raise GitHubUnavailableError("GitHub API is unreachable.") from exc
    _raise_for_github_status(response, "fetching authenticated user")
    data = response.json()
    if not isinstance(data, dict):
        raise GitHubAccessError("GitHub returned an invalid user profile.")
    return data


def get_user_org_membership(user_token: str, org_login: str, config: GitHubConfig) -> dict:
    """Return the authenticated user's membership in a GitHub organisation (requires Members: read)."""
    encoded_org = quote(org_login, safe="")
    try:
        with _client() as client:
            response = client.get(
                f"{config.api_base}/user/memberships/orgs/{encoded_org}",
                headers=_api_headers(user_token),
            )
    except httpx.HTTPError as exc:
        raise GitHubUnavailableError("GitHub API is unreachable.") from exc
    _raise_for_github_status(response, "checking organisation membership")
    data = response.json()
    if not isinstance(data, dict):
        raise GitHubAccessError("GitHub returned an invalid organisation membership response.")
    return data


def list_user_installations(user_token: str, config: GitHubConfig) -> list[dict]:
    """Return installations visible to the authenticated GitHub user."""
    results: list[dict] = []
    try:
        with _client() as client:
            for page in range(1, 6):
                response = client.get(
                    f"{config.api_base}/user/installations",
                    headers=_api_headers(user_token),
                    params={"per_page": 100, "page": page},
                )
                _raise_for_github_status(response, "listing user installations")
                batch = response.json().get("installations") or []
                results.extend(batch)
                if len(batch) < 100:
                    break
    except httpx.HTTPError as exc:
        raise GitHubUnavailableError("GitHub API is unreachable.") from exc
    return results


def list_user_installation_repositories(
    user_token: str,
    installation_id: int,
    config: GitHubConfig,
) -> list[dict]:
    """List repositories the authenticated GitHub user can access in this installation."""
    results: list[dict] = []
    try:
        with _client() as client:
            for page in range(1, 6):
                response = client.get(
                    f"{config.api_base}/user/installations/{installation_id}/repositories",
                    headers=_api_headers(user_token),
                    params={"per_page": 100, "page": page},
                )
                _raise_for_github_status(response, "listing installation repositories")
                batch = response.json().get("repositories") or []
                results.extend(batch)
                if len(batch) < 100:
                    break
    except httpx.HTTPError as exc:
        raise GitHubUnavailableError("GitHub API is unreachable.") from exc
    return results


def resolve_branch_commit_sha(
    installation_token: str,
    full_name: str,
    branch: str,
    config: GitHubConfig,
) -> str:
    """Resolve a branch name to a pinned 40-hex commit SHA on the server."""
    encoded_branch = quote(branch, safe="")
    url = f"{config.api_base}/repos/{full_name}/branches/{encoded_branch}"
    try:
        with _client() as client:
            response = client.get(url, headers=_api_headers(installation_token))
    except httpx.HTTPError as exc:
        raise GitHubUnavailableError("GitHub API is unreachable.") from exc
    _raise_for_github_status(response, "branch resolution")
    sha = ((response.json().get("commit") or {}).get("sha") or "").lower()
    if not COMMIT_SHA_RE.fullmatch(sha):
        raise GitHubAccessError("GitHub returned an invalid commit SHA for that branch.")
    return sha


def download_repository_zipball(
    installation_token: str,
    full_name: str,
    commit_sha: str,
    destination: Path,
    config: GitHubConfig,
    max_bytes: int = MAX_DOWNLOAD_BYTES,
) -> None:
    """Download a repo zipball at a fixed SHA, allowing only GitHub hosts and never leaking the token."""
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        raise GitHubAccessError("Invalid commit SHA.")

    api_host = (urlparse(config.api_base).hostname or "").lower().rstrip(".")
    current_url = f"{config.api_base}/repos/{full_name}/zipball/{commit_sha}"
    try:
        with _client(timeout=30.0) as client:
            for _ in range(MAX_REDIRECTS + 1):
                parsed = urlparse(current_url)
                host = (parsed.hostname or "").lower().rstrip(".")
                headers = {"Accept": "application/vnd.github+json"}
                # Send the installation token ONLY to the GitHub API host, never to redirect targets.
                if host == api_host:
                    headers["Authorization"] = f"Bearer {installation_token}"

                with client.stream("GET", current_url, headers=headers) as response:
                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("location")
                        if not location:
                            raise GitHubAccessError("GitHub redirect response was missing a Location header.")
                        next_url = urljoin(current_url, location)
                        if not is_allowed_github_download_url(next_url):
                            raise GitHubAccessError("Refused redirect to a non-GitHub download host.")
                        current_url = next_url
                        continue

                    _raise_for_github_status(response, "repository archive download")
                    total = 0
                    with destination.open("wb") as out:
                        for chunk in response.iter_bytes(64 * 1024):
                            total += len(chunk)
                            if total > max_bytes:
                                out.close()
                                destination.unlink(missing_ok=True)
                                raise GitHubArchiveTooLargeError(
                                    f"Repository archive exceeds the {max_bytes // (1024 * 1024)} MB download limit."
                                )
                            out.write(chunk)
                    os.chmod(destination, 0o644)
                    return
            raise GitHubAccessError("Too many redirects while downloading repository archive.")
    except (GitHubArchiveTooLargeError, GitHubAccessError, GitHubUnavailableError):
        destination.unlink(missing_ok=True)
        raise
    except httpx.HTTPError as exc:
        destination.unlink(missing_ok=True)
        raise GitHubUnavailableError("GitHub archive download failed due to a network error.") from exc
