# -*- coding: utf-8 -*-
"""Workspace-isolated async storage manager with per-workspace concurrency locks."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from redactor import VaultState

POLICY_FILE = "privacy_policy.json"
VAULT_FILE = "privacy_vault.json"
AUDIT_FILE = "privacy_audit.json"

VALID_MODES = ("standard", "strict", "block_secrets", "off")
MAX_AUDIT_ENTRIES = 200

DEFAULT_POLICY: dict[str, Any] = {
    "mode": "standard",
    "custom_terms": [],
    "inject_reminder": True,
}


class PrivacyStore:
    """Serializes read-modify-write cycles per workspace using asyncio.Lock.

    Follows QwenPaw SDK 1.x persistence guidelines:
    - Uses async storage APIs (aread_json / awrite_json / adelete) only.
    - Holds per-workspace locks on the plugin instance (recreated on reload).
    - Never writes raw secrets into audit logs; only masked previews and tokens.
    """

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}

    def lock_for(self, workspace_id: str) -> asyncio.Lock:
        key = workspace_id or "__default__"
        lock = self._locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[key] = lock
        return lock

    async def load_policy(self, storage: Any) -> dict[str, Any]:
        raw = await storage.aread_json(POLICY_FILE, None)
        policy = dict(DEFAULT_POLICY)
        if isinstance(raw, dict):
            mode = raw.get("mode")
            if mode in VALID_MODES:
                policy["mode"] = mode
            terms = raw.get("custom_terms")
            if isinstance(terms, list):
                policy["custom_terms"] = [
                    t.strip() for t in terms if isinstance(t, str) and len(t.strip()) >= 2
                ]
            if isinstance(raw.get("inject_reminder"), bool):
                policy["inject_reminder"] = raw["inject_reminder"]
        return policy

    async def save_policy(self, storage: Any, policy: dict[str, Any]) -> None:
        clean = {
            "mode": policy.get("mode", "standard") if policy.get("mode") in VALID_MODES else "standard",
            "custom_terms": sorted({
                t.strip()
                for t in (policy.get("custom_terms") or [])
                if isinstance(t, str) and len(t.strip()) >= 2
            }),
            "inject_reminder": bool(policy.get("inject_reminder", True)),
        }
        await storage.awrite_json(POLICY_FILE, clean)

    async def load_vault(self, storage: Any) -> VaultState:
        raw = await storage.aread_json(VAULT_FILE, None)
        return VaultState.from_dict(raw)

    async def save_vault(self, storage: Any, vault: VaultState) -> None:
        await storage.awrite_json(VAULT_FILE, vault.to_dict())

    async def clear_vault(self, storage: Any) -> None:
        await storage.awrite_json(VAULT_FILE, VaultState().to_dict())

    async def append_audit(
        self,
        storage: Any,
        *,
        source: str,
        session_id: str,
        mode: str,
        blocked: bool,
        detections: tuple[dict[str, str], ...],
        counts_by_category: dict[str, int],
    ) -> None:
        log = await storage.aread_json(AUDIT_FILE, [])
        if not isinstance(log, list):
            log = []
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "source": source,
            "session_id": session_id,
            "mode": mode,
            "blocked": blocked,
            "total": sum(counts_by_category.values()),
            "counts": dict(counts_by_category),
            "items": list(detections),
        }
        log.append(entry)
        if len(log) > MAX_AUDIT_ENTRIES:
            log = log[-MAX_AUDIT_ENTRIES:]
        await storage.awrite_json(AUDIT_FILE, log)

    async def load_audit(self, storage: Any, limit: int = 20) -> list[dict[str, Any]]:
        log = await storage.aread_json(AUDIT_FILE, [])
        if not isinstance(log, list):
            return []
        if limit <= 0:
            return list(log)
        return list(log[-limit:])
