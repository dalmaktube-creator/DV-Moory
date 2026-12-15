from pathlib import Path
import re

root = Path(__file__).resolve().parents[1]
source = (root / "src/moory/server.py").read_text(encoding="utf-8")

# The version is repeated in four places; they must never drift.
_pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
_init = (root / "src/moory/__init__.py").read_text(encoding="utf-8")
_versions = {
    re.search(r'^version = "([^"]+)"', _pyproject, re.M).group(1),
    re.search(r'__version__ = "([^"]+)"', _init).group(1),
    re.search(r'\bversion="([^"]+)"', source).group(1),
    re.search(r'GH_USER_AGENT = "Moory/([^"]+)"', source).group(1),
}
assert len(_versions) == 1, f"version drift across sources: {_versions}"

required = [
    'version="2.2.0"',
    "branch_write_allowed",
    "writable_branches",
    "CREATE BRANCH",
    "DELETE BRANCH",
    "delete_branch",
    "project_lock",
    "AUDIT_LOCK",
    "shell=False",
    "start_new_session=True",
    "TOKEN_LOCK",
    "Repository is not allowlisted",
    "PROJECTS_FILE",
    'GITHUB_AUTH_MODE',
    'fine_grained_pat',
    'MOORY_GITHUB_TOKEN_PATH',
    'worker_context',
    'detail=full as an explicit escape hatch',
    'safe_search_candidate',
    'filtered_sensitive_matches',
    'AKIA[0-9A-Z]{16,}',
    'repository_map',
    'moory_tool_catalog',
    'validate_project',
    'Repository code was parsed but not executed.',
    'apply_change_set',
    'validation_profile',
    'clean_after_rollback',
    'release_readiness',
    'remote_fully_synced',
    'latest_ci_matches_head',
    'github_release_available',
    'set(registered).issubset(set(installed_repos))',
    'Audit log unavailable; GitHub write blocked',
    'apply_patch_preflight',
    'error_groups',
    '"partial": bool(unavailable)',
    '"unavailable": unavailable',
    'Symbolic links are not readable',
    'rename to ',
    'copy to ',
    "GitHub API path is not allowlisted",
    "github_merge_pull_request",
    "github_mark_pull_request_ready",
    "github_get_actions_log",
    "github_create_release",
    "Possible secret detected; GitHub write blocked",
    "github_list_deployments",
    "github_get_deployment",
    "github_create_deployment",
    "github_create_deployment_status",
    "github_list_environments",
    "github_get_environment",
    "github_upsert_environment",
    "github_list_actions_variables",
    "github_upsert_actions_variable",
    "github_get_pages",
    "github_configure_pages",
    "github_request_pages_build",
    "github_list_workflows",
    "github_get_workflow",
    "github_set_workflow_state",
    "github_list_repository_artifacts",
    "github_get_artifact",
    "github_list_commit_checks",
    "github_get_check_run",
    "github_create_check_run",
    "github_update_check_run",
    "github_list_commit_statuses",
    "github_create_commit_status",
    "github_list_secret_scanning_alerts",
    "github_get_secret_scanning_alert",
    "github_list_secret_scanning_locations",
    "github_update_secret_scanning_alert",
    "github_list_code_scanning_alerts",
    "github_get_code_scanning_alert",
    "github_update_code_scanning_alert",
    "github_list_dependabot_alerts",
    "github_get_dependabot_alert",
    "github_list_code_quality_findings",
    "github_list_secret_scanning_bypass_requests",
    "github_get_secret_scanning_bypass_request",
    "github_list_repository_security_advisories",
    "github_get_repository_security_advisory",
    "github_create_repository_security_advisory",
    "github_update_repository_security_advisory",
    "github_get_sbom",
    "github_list_attestations",
    "github_create_attestation",
    "github_list_packages",
    "github_list_package_versions",
    "github_submit_dependency_snapshot",
    "github_list_artifact_metadata",
    "github_create_artifact_storage_record",
    "github_create_artifact_deployment_record",
    "github_list_labels",
    "github_upsert_label",
    "github_list_milestones",
    "github_upsert_milestone",
    "github_get_requested_reviewers",
    "github_request_pull_request_reviewers",
    "github_add_issue_assignees",
    "github_list_discussions",
    "github_get_discussion",
    "github_create_discussion",
    "github_comment_discussion",
    "github_update_discussion",
    "github_get_pull_request_queue_state",
    "github_set_pull_request_queue_state",
    "github_get_repository_settings",
    "github_update_repository_settings",
    "github_list_collaborators",
    "github_upsert_collaborator",
    "github_list_repository_invitations",
    "github_list_rulesets",
    "github_get_ruleset",
    "github_upsert_ruleset",
    "github_get_custom_property_values",
    "github_update_custom_property_values",
]
for value in required:
    assert value in source, value

for forbidden in [
    'shell=True',
    'os.system(',
    'method="DELETE"',
    'push --force',
    'reset --hard',
]:
    assert forbidden not in source, forbidden

print("Static security checks passed")

bootstrap = (root / "install.sh").read_text(encoding="utf-8")
installer = (root / "scripts/install.sh").read_text(encoding="utf-8")
readme = (root / "README.md").read_text(encoding="utf-8")
menu = (root / "scripts/moory").read_text(encoding="utf-8")
setup = (root / "scripts/moory-setup").read_text(encoding="utf-8")
importer = (root / "scripts/import-quick-repos.py").read_text(encoding="utf-8")
update = (root / "scripts/update.sh").read_text(encoding="utf-8")
uninstall = (root / "scripts/uninstall.sh").read_text(encoding="utf-8")
restore = (root / "scripts/restore.sh").read_text(encoding="utf-8")
caddy = (root / "scripts/configure-caddy.sh").read_text(encoding="utf-8")
fetch = (root / "scripts/fetch.sh").read_text(encoding="utf-8")
health = (root / "scripts/healthcheck.sh").read_text(encoding="utf-8")
assert "MOORY_SOURCE_DIR" not in bootstrap
assert "rm -rf /opt/moory" in bootstrap
for gate in ("ubuntu:22.04|ubuntu:24.04|debian:12|debian:13",):
    assert gate in bootstrap
    assert gate in installer
assert "Moory requires Python 3.10 or newer" in installer
assert "ensure-caddy.sh" in installer
assert "dl.cloudsmith.io/public/caddy/stable" in (root / "scripts/ensure-caddy.sh").read_text(encoding="utf-8")
assert "https://raw.githubusercontent.com/dalmaktube-creator/DV-Moory/main/install.sh" in readme
assert "Project name is already registered" in menu
assert 'source "$INSTALL_CONFIG"' in update
assert 'sed "s|@MOORY_ROOT@|$ROOT|g"' in update
assert 'rm -rf --one-file-system -- "$target"' in uninstall
assert 'moory-lab-mcp.service' in uninstall
assert 'moory-test-broker.service' in uninstall
assert 'source "$INSTALL_CONFIG"' not in uninstall
assert 'Domain, port & HTTPS' in menu
assert 'Backup & restore' in menu
assert '-C "$ROOT" config/projects.json' in menu
assert 'Backup contains unexpected files' in restore
assert 'Restore health check failed; rolling back registry' in restore
assert '"next_page": safe_page + 1' in source
assert 'trap rollback ERR' in caddy
assert 'fetch --prune --prune-tags --tags origin' in fetch
assert 'remote.origin.fetch' in fetch
assert 'GIT_TERMINAL_PROMPT=0' in fetch
assert 'GIT_ASKPASS=' in fetch
assert 'x-access-token' in fetch
assert 'config/github-auth.env' in fetch
assert 'NEXT_VENV=' in update
assert 'chmod 755 "$NEXT_VENV"' in update
assert 'VENV_SWAPPED=1' in update
assert 'mv "$PREVIOUS_VENV" "$ROOT/venv"' in update
assert 'relocate_venv "$NEXT_VENV" "$ROOT/venv"' in update
assert '"$ROOT/venv/bin/pip" --version' in update
assert '--force-reinstall' not in update
assert '"$ROOT/venv/bin/pip" install' not in update
assert 'tools/list' in health
assert 'github_health' in health
assert 'authentication' in health
assert 'projects registry validation' in health
assert '"$ROOT/venv/bin/python" /usr/local/lib/moory/import-quick-repos.py' in menu
assert 'if [[ -n ${MOORY_DOMAIN:-} ]]' in setup
assert 'github_app_installation_token' in importer
assert '/installation/repositories' in importer
assert 'ALL to register every available repository' in importer
assert 'moory-app-token-' in importer
assert 'temporary_token_path.unlink' in importer
assert 'pull ' not in fetch


# OAuth is the in-app authorization server (auth phase B): CIMD/DCR with
# allowlists, passkey owner login, PKCE S256. No third-party IdP code.
assert (root / "src/moory/oauth.py").exists()
oauth_text = (root / "src/moory/oauth.py").read_text(encoding="utf-8")
for marker in ("CIMD_HOSTS", "redirect_allowed", "code_challenge", "passkey"):
    assert marker in oauth_text, marker
assert "Auth is enforced inside Moory" in caddy
assert "X-Forwarded-For" in caddy
assert 'public endpoint must reject unauthenticated requests' in health
assert '/usr/local/lib/moory/healthcheck.sh; }' in update
assert '/usr/local/lib/moory/healthcheck.sh --public' in update
assert 'Updated runtime failed end-to-end health checks' in update
print("In-app identity authentication checks passed")

# Regression: upgrading from a pre-auth install ran the old updater, which
# never created state/, but the new unit listed it in ReadWritePaths, so
# systemd killed the service with 226/NAMESPACE and the update rolled back.
# The unit must tolerate a missing state dir and create it before start,
# and both install and update must create it owned by moory with mode 750.
unit = (root / "systemd/moory.service").read_text(encoding="utf-8")
assert "ReadWritePaths=@MOORY_ROOT@/repos @MOORY_ROOT@/logs -@MOORY_ROOT@/state" in unit
assert "ExecStartPre=+/bin/sh -c" in unit
assert "test ! -L @MOORY_ROOT@/state" in unit
assert "/usr/bin/install -d -o moory -g moory -m 750 @MOORY_ROOT@/state" in unit
assert 'install -d -o moory -g moory -m 750 "$ROOT/state"' in installer
assert 'install -d -o moory -g moory -m 750 "$ROOT/state"' in update
print("State directory upgrade checks passed")
