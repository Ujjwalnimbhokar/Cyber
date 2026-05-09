"""
Module 6: Cloud IAM Security Review.

Loads two AWS-style IAM policies (insecure + secure) from `data/` and
computes a risk score for each so the UI can highlight the difference.

Checks performed (each adds points to the risk score):

    +50  Allow with Action "*"        -> full administrative access
    +30  Allow with Resource "*"      -> applies to every resource
    +20  Principal "*" or AWS "*"     -> public access, anyone can use
    +15  Allow without any Condition  -> no extra guardrails (MFA / VPC)
    +10  Sensitive write/delete actions allowed without Condition
    -15  Explicit Deny statement present (defense in depth)
"""

import os
import json

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")

_SENSITIVE_ACTIONS = (
    "s3:DeleteObject", "s3:DeleteBucket",
    "iam:DeleteUser", "iam:CreateAccessKey", "iam:PassRole",
    "ec2:TerminateInstances", "kms:Decrypt",
)


def _load(name: str) -> dict:
    with open(os.path.join(DATA_DIR, name), "r", encoding="utf-8") as f:
        return json.load(f)


def _wildcard(value) -> bool:
    if value == "*":
        return True
    if isinstance(value, list) and "*" in value:
        return True
    return False


def _has_sensitive_action(actions) -> bool:
    if isinstance(actions, str):
        actions = [actions]
    if not isinstance(actions, list):
        return False
    return any(a in _SENSITIVE_ACTIONS for a in actions)


def _score(policy: dict) -> dict:
    risk = 0
    reasons = []
    has_explicit_deny = False

    for stmt in policy.get("Statement", []):
        effect = stmt.get("Effect")
        actions = stmt.get("Action")
        resources = stmt.get("Resource")
        principal = stmt.get("Principal")
        has_condition = "Condition" in stmt

        if effect == "Deny":
            has_explicit_deny = True
            continue

        if effect != "Allow":
            continue

        if _wildcard(actions):
            risk += 50
            reasons.append("CRITICAL: Allow with Action '*' (full admin access).")
        if _wildcard(resources):
            risk += 30
            reasons.append("HIGH: Allow with Resource '*' (every resource in scope).")
        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
            risk += 20
            reasons.append("HIGH: Principal '*' allows ANY AWS account.")
        if not has_condition:
            risk += 15
            reasons.append("MEDIUM: No Condition block (no MFA / VPC / IP guardrails).")
        if _has_sensitive_action(actions) and not has_condition:
            risk += 10
            reasons.append("MEDIUM: Sensitive action allowed without Condition.")

    if has_explicit_deny:
        risk = max(risk - 15, 0)
        reasons.append("GOOD: Explicit Deny present (defense in depth).")

    risk = min(risk, 100)
    rating = "LOW" if risk < 25 else "MEDIUM" if risk < 60 else "HIGH"
    return {"risk_score": risk, "rating": rating, "reasons": reasons}


def compare() -> dict:
    insecure = _load("iam_insecure.json")
    secure = _load("iam_secure.json")
    return {
        "insecure": {"policy": insecure, "analysis": _score(insecure)},
        "secure":   {"policy": secure,   "analysis": _score(secure)},
        "recommendations": [
            "Always start from 'deny everything' and grant only what is needed.",
            "Avoid wildcards ('*') in Action, Resource and Principal.",
            "Use Conditions (e.g. aws:SourceVpc, aws:MultiFactorAuthPresent).",
            "Add an explicit Deny on destructive actions (defense in depth).",
            "Enable CloudTrail and review access with IAM Access Analyzer.",
            "Rotate keys; prefer IAM Roles + STS over long-lived access keys.",
        ],
    }
