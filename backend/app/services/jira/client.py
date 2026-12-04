import ipaddress
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import httpx


class JiraConfigError(Exception):
    """Raised when Jira Cloud configuration is missing or fails SSRF validation."""


class JiraApiError(Exception):
    """Raised when Jira Cloud returns an error response or network failure occurs."""

    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.status_code = status_code


class JiraRateLimitError(JiraApiError):
    """Raised when Jira Cloud enforces HTTP 429 rate limiting."""

    def __init__(self, message: str, retry_after: Optional[int] = None):
        super().__init__(message, status_code=429)
        self.retry_after = retry_after


def validate_jira_base_url(raw_url: str) -> str:
    """
    Validate Jira Cloud base URL to prevent SSRF attacks.
    Requires HTTPS, disallows embedded credentials, disallows private/loopback/link-local IPs,
    and requires an Atlassian Cloud domain (*.atlassian.net).
    """
    cleaned = (raw_url or "").strip().rstrip("/")
    if not cleaned:
        raise JiraConfigError("JIRA_BASE_URL is not configured.")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https":
        raise JiraConfigError("JIRA_BASE_URL must use HTTPS (e.g., https://your-org.atlassian.net).")

    if parsed.username or parsed.password:
        raise JiraConfigError("JIRA_BASE_URL must not contain embedded credentials.")

    if not parsed.hostname:
        raise JiraConfigError("JIRA_BASE_URL must include a valid hostname.")

    hostname = parsed.hostname.lower().rstrip(".")
    if parsed.port not in (None, 443):
        raise JiraConfigError("JIRA_BASE_URL must use standard HTTPS port 443.")

    if parsed.path not in ("", "/"):
        raise JiraConfigError("JIRA_BASE_URL should be the site root URL without subpaths.")

    blocked_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "metadata.google.internal"}
    if hostname in blocked_hosts or hostname.endswith((".local", ".internal", ".localhost")):
        raise JiraConfigError("JIRA_BASE_URL cannot target local or internal hostnames.")

    try:
        ip_obj = ipaddress.ip_address(hostname)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise JiraConfigError("JIRA_BASE_URL cannot target private or reserved IP addresses.")
    except ValueError:
        pass

    if not hostname.endswith(".atlassian.net") or len(hostname) <= len(".atlassian.net"):
        raise JiraConfigError(
            "JIRA_BASE_URL must be a valid Atlassian Jira Cloud domain (https://<workspace>.atlassian.net)."
        )

    return f"https://{hostname}"


def text_to_adf(text: str) -> Dict[str, Any]:
    """Convert plain text paragraphs into Jira Cloud REST API v3 Atlassian Document Format (ADF)."""
    lines = (text or "").splitlines()
    content: List[Dict[str, Any]] = []
    for line in lines:
        if line.strip():
            content.append({
                "type": "paragraph",
                "content": [{"type": "text", "text": line}],
            })
    if not content:
        content.append({
            "type": "paragraph",
            "content": [{"type": "text", "text": "No description provided."}],
        })
    return {
        "type": "doc",
        "version": 1,
        "content": content,
    }


def extract_text_from_adf(value: Any) -> str:
    """Recursively extract readable plain text from Jira Cloud ADF structures."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n".join(filter(None, (extract_text_from_adf(item) for item in value)))
    if isinstance(value, dict):
        node_type = value.get("type")
        if node_type == "text":
            return value.get("text", "")
        if node_type == "hardBreak":
            return "\n"
        children = value.get("content", [])
        separator = "\n" if node_type in ("doc", "paragraph", "bulletList", "orderedList", "listItem") else " "
        parts = [extract_text_from_adf(c) for c in children]
        return separator.join(p for p in parts if p)
    return str(value)


class JiraCloudClient:
    """
    HTTP client for Atlassian Jira Cloud REST API v3.
    Uses HTTP Basic Authentication (account email + API token) with timeout and 429 retry handling.
    Never logs authorization headers or tokens.
    """

    def __init__(
        self,
        base_url: str,
        user_email: str,
        api_token: str,
        timeout_seconds: float = 15.0,
        max_retries: int = 2,
        transport: Optional[httpx.BaseTransport] = None,
    ):
        self.base_url = validate_jira_base_url(base_url)
        self.user_email = (user_email or "").strip()
        self.api_token = (api_token or "").strip()
        if not self.user_email:
            raise JiraConfigError("JIRA_USER_EMAIL is not configured.")
        if not self.api_token:
            raise JiraConfigError("JIRA_API_TOKEN is not configured.")

        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._transport = transport

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

        last_exception: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                with httpx.Client(
                    auth=(self.user_email, self.api_token),
                    headers=headers,
                    timeout=self.timeout_seconds,
                    transport=self._transport,
                ) as client:
                    response = client.request(
                        method=method,
                        url=url,
                        params=params,
                        json=json_body,
                    )

                if response.status_code == 429:
                    retry_after_raw = response.headers.get("Retry-After", "2")
                    try:
                        retry_after = max(1, min(int(retry_after_raw), 10))
                    except ValueError:
                        retry_after = 2
                    if attempt < self.max_retries:
                        time.sleep(retry_after)
                        continue
                    raise JiraRateLimitError(
                        f"Jira Cloud API rate limit exceeded (HTTP 429). Retry after {retry_after}s.",
                        retry_after=retry_after,
                    )

                if response.status_code in (401, 403):
                    raise JiraApiError(
                        "Jira Cloud authentication or permission check failed. Verify JIRA_USER_EMAIL, JIRA_API_TOKEN, and project permissions.",
                        status_code=response.status_code,
                    )

                if response.status_code == 404:
                    raise JiraApiError(
                        f"Jira resource not found at {path}.",
                        status_code=404,
                    )

                if response.status_code >= 500 and attempt < self.max_retries:
                    time.sleep(1 * (attempt + 1))
                    continue

                if response.status_code >= 400:
                    err_detail = self._extract_jira_error(response)
                    raise JiraApiError(
                        f"Jira Cloud API error ({response.status_code}): {err_detail}",
                        status_code=response.status_code,
                    )

                if response.status_code == 204 or not response.content:
                    return {}
                return response.json()

            except JiraApiError:
                raise
            except httpx.TimeoutException as exc:
                last_exception = exc
                if attempt < self.max_retries:
                    time.sleep(1)
                    continue
                raise JiraApiError("Jira Cloud API request timed out.") from exc
            except httpx.RequestError as exc:
                last_exception = exc
                raise JiraApiError(f"Network error communicating with Jira Cloud: {type(exc).__name__}") from exc

        raise JiraApiError(f"Jira Cloud request failed: {last_exception}")

    @staticmethod
    def _extract_jira_error(response: httpx.Response) -> str:
        try:
            data = response.json()
            messages = data.get("errorMessages") or []
            errors = data.get("errors") or {}
            parts = [str(m) for m in messages if m]
            for field, msg in errors.items():
                parts.append(f"{field}: {msg}")
            if parts:
                return "; ".join(parts)
        except Exception:
            pass
        return response.text[:250] or "Unknown Jira error"

    def get_myself(self) -> Dict[str, Any]:
        return self._request("GET", "/rest/api/3/myself")

    def get_project(self, project_key: str) -> Dict[str, Any]:
        return self._request("GET", f"/rest/api/3/project/{project_key}")

    def get_project_statuses(self, project_key: str) -> List[Dict[str, Any]]:
        return self._request("GET", f"/rest/api/3/project/{project_key}/statuses")

    def get_assignable_users(self, project_key: str, max_results: int = 50) -> List[Dict[str, Any]]:
        return self._request(
            "GET",
            "/rest/api/3/user/assignable/search",
            params={"project": project_key, "maxResults": max_results},
        )

    def create_issue(
        self,
        project_key: str,
        summary: str,
        description_text: str,
        issue_type: str = "Task",
        priority_name: Optional[str] = None,
        assignee_account_id: Optional[str] = None,
        labels: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        fields: Dict[str, Any] = {
            "project": {"key": project_key},
            "summary": summary[:254],
            "description": text_to_adf(description_text),
            "issuetype": {"name": issue_type},
        }
        if priority_name:
            fields["priority"] = {"name": priority_name}
        if assignee_account_id:
            fields["assignee"] = {"accountId": assignee_account_id}
        if labels:
            # Jira labels cannot contain spaces
            clean_labels = [lbl.replace(" ", "_")[:250] for lbl in labels if lbl and lbl.strip()]
            if clean_labels:
                fields["labels"] = clean_labels[:15]

        return self._request("POST", "/rest/api/3/issue", json_body={"fields": fields})

    def get_issue(self, issue_key: str) -> Dict[str, Any]:
        return self._request("GET", f"/rest/api/3/issue/{issue_key}")

    def search_issues(
        self,
        jql: str,
        max_results: int = 50,
        next_page_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {
            "jql": jql,
            "maxResults": max_results,
            "fields": ",".join([
                "summary",
                "description",
                "issuetype",
                "status",
                "priority",
                "assignee",
                "reporter",
                "labels",
                "created",
                "updated",
                "resolutiondate",
                "project",
            ]),
        }
        if next_page_token:
            params["nextPageToken"] = next_page_token
        return self._request("GET", "/rest/api/3/search/jql", params=params)

    def get_transitions(self, issue_key: str) -> List[Dict[str, Any]]:
        data = self._request("GET", f"/rest/api/3/issue/{issue_key}/transitions")
        return data.get("transitions", [])

    def transition_issue(self, issue_key: str, transition_id: str) -> None:
        self._request(
            "POST",
            f"/rest/api/3/issue/{issue_key}/transitions",
            json_body={"transition": {"id": str(transition_id)}},
        )

    def get_comments(self, issue_key: str) -> List[Dict[str, Any]]:
        data = self._request("GET", f"/rest/api/3/issue/{issue_key}/comment")
        return data.get("comments", [])

    def add_comment(self, issue_key: str, comment_text: str) -> Dict[str, Any]:
        return self._request(
            "POST",
            f"/rest/api/3/issue/{issue_key}/comment",
            json_body={"body": text_to_adf(comment_text)},
        )

    def assign_issue(self, issue_key: str, account_id: Optional[str]) -> None:
        self._request(
            "PUT",
            f"/rest/api/3/issue/{issue_key}/assignee",
            json_body={"accountId": account_id},
        )
