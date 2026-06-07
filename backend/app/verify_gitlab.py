"""Verify that the configured GitLab token can access the target project API."""

from app.core.config import get_settings
from app.integrations.gitlab import GitLabClient, GitLabRequestError


def main() -> int:
    settings = get_settings()
    if not settings.gitlab_enabled:
        print("[ERROR] GitLab integration is disabled")
        return 2

    client = GitLabClient(
        base_url=settings.gitlab_base_url or "",
        project_id=settings.gitlab_project_id or "",
        access_token=settings.gitlab_access_token_value or "",
    )
    try:
        client.list_open_issues(
            labels=settings.gitlab_issue_label_list,
            per_page=1,
            max_pages=1,
        )
    except GitLabRequestError as exc:
        print(f"[ERROR] GitLab project API verification failed: {exc}")
        return 1

    print("[OK] GitLab token can read the configured project issue API")
    print("[INFO] Issue write permission is exercised by the first eligible pipeline finding")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
