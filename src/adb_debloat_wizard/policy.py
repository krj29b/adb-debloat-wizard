"""Centralized deterministic package eligibility and critical-package policy rules."""

from __future__ import annotations

from dataclasses import dataclass

CRITICAL_PACKAGE_TOKENS: tuple[str, ...] = (
    "systemui",
    "webview",
    "launcher",
    "telephony",
    "permissioncontroller",
    "keychain",
    "biometrics",
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.android.settings",
)


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    """Result of evaluating deterministic package mutation eligibility."""

    allowed: bool
    reason: str | None = None


def is_potentially_critical(package: str) -> bool:
    """Return True when a package name matches a critical Android component token."""
    low = package.lower()
    return any(tok in low for tok in CRITICAL_PACKAGE_TOKENS)


def check_package_policy_block(package: str) -> str | None:
    """Return a structured policy block reason when a package is ineligible for automated mutation."""
    if is_potentially_critical(package):
        return "critical_package"
    return None


def _state_skip_reason(state: str) -> str:
    return {
        "disabled": "already_disabled",
        "uninstalled": "already_uninstalled",
        "absent": "absent_in_profile",
    }.get(state, "unknown_state")


def evaluate_package_eligibility(
    *,
    package: str,
    is_conflict: bool,
    package_state: str,
) -> PolicyDecision:
    """Evaluate conflict, critical-package policy, and recorded state uniformly."""
    if is_conflict:
        return PolicyDecision(allowed=False, reason="conflict")
    policy_reason = check_package_policy_block(package)
    if policy_reason is not None:
        return PolicyDecision(allowed=False, reason=policy_reason)
    if package_state != "enabled":
        return PolicyDecision(allowed=False, reason=_state_skip_reason(package_state))
    return PolicyDecision(allowed=True, reason=None)
