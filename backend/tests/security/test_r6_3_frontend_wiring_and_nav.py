"""Phase 8 Wave R6 (Batch R6.3) regression tests for QA-G-05/FINAL-AUDIT-06, QA-J-01/FINAL-AUDIT-07,
QA-L-03/FINAL-AUDIT-08, FINAL-AUDIT-09, and FINAL-AUDIT-10 (frontend).
"""

from __future__ import annotations

from pathlib import Path
import re


def test_r63_frontend_lifecycle_races_error_visibility_and_nav_context() -> None:
    """Verify R6.3 frontend fixes across CryptoLabView, JobsAndToolsViews, SettingsView, App, AuditLogView, AdminUsersView, and ForensicsLabView."""
    repo_root = Path(__file__).resolve().parents[3]
    fe_src = repo_root / "frontend" / "src"

    # 1. QA-G-05 / FINAL-AUDIT-06: CryptoLabView mount/unmount effect must NOT depend on challengeSearch/includeArchivedChallenges
    crypto_src = (fe_src / "features" / "labs" / "CryptoLabView.tsx").read_text(encoding="utf-8")
    assert "tracker.unmount()" in crypto_src
    # Ensure tracker.unmount() is in an effect whose dependency array is [loadCryptoCatalog], NOT [loadCryptoBootstrap, ...]
    unmount_match = re.search(
        r"tracker\.unmount\(\);\s*\};\s*\},\s*(\[[^\]]*\])\)", crypto_src
    )
    assert unmount_match is not None, "Expected tracker.unmount() cleanup effect in CryptoLabView.tsx"
    assert "challengeSearch" not in unmount_match.group(1)
    assert "loadCryptoBootstrap" not in unmount_match.group(1)
    assert "selectedChallengeIdRef.current === ch.id" in crypto_src

    # 2. QA-J-01 / FINAL-AUDIT-07: JobsHistoryView has challengeListReqSeqRef and ensureSelectedChallengePresent
    jobs_src = (fe_src / "features" / "jobs" / "JobsAndToolsViews.tsx").read_text(encoding="utf-8")
    assert "challengeListReqSeqRef" in jobs_src
    assert "reqId !== challengeListReqSeqRef.current" in jobs_src
    assert "ensureSelectedChallengePresent(challenges, pinnedFilterChallenge)" in jobs_src
    assert "isResolvingChallengeStatus" in jobs_src

    # 3. QA-L-03 / FINAL-AUDIT-08: SettingsView renders error alert + Retry outside admin-only block
    settings_src = (fe_src / "features" / "settings" / "SettingsView.tsx").read_text(
        encoding="utf-8"
    )
    admin_block_end = settings_src.index("Non-Secret Configuration")
    error_alert_idx = settings_src.index('role="alert"')
    # Error alert must appear AFTER the admin upsert form's closing `{user.role === "admin" ? (...) : null}`
    assert error_alert_idx < admin_block_end
    admin_null_idx = settings_src.index(") : null}", settings_src.index('user.role === "admin"'))
    assert error_alert_idx > admin_null_idx
    assert "Retry" in settings_src
    assert "mountedRef.current" in settings_src

    # 4. FINAL-AUDIT-09: App.tsx clears cryptoContext and forensicsContext on top-level navigation
    app_src = (fe_src / "App.tsx").read_text(encoding="utf-8")
    nav_start = app_src.index("const navigateToTopLevelSection = useCallback(")
    nav_end = app_src.index("const openChallengeWorkspace = useCallback(")
    nav_block = app_src[nav_start:nav_end]
    assert "setCryptoContext({});" in nav_block
    assert "setForensicsContext({});" in nav_block

    # 5. FINAL-AUDIT-10 (frontend): AuditLogView & AdminUsersView suppress empty table on error; ForensicsLabView checks isSafePngDataUrl
    audit_src = (fe_src / "features" / "audit" / "AuditLogView.tsx").read_text(encoding="utf-8")
    assert "events.length === 0 ? (" in audit_src
    users_src = (fe_src / "features" / "admin" / "AdminUsersView.tsx").read_text(encoding="utf-8")
    assert "users.length === 0 ? (" in users_src
    for_src = (fe_src / "features" / "labs" / "ForensicsLabView.tsx").read_text(encoding="utf-8")
    assert "function isSafePngDataUrl(" in for_src
    assert 'url.startsWith("data:image/png;base64,")' in for_src
