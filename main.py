# -*- coding: utf-8 -*-
"""Privacy Guard Hook — QwenPaw SDK 1.0+ Plugin.

Intercepts user messages in PRE_DISPATCH before they reach external LLM
providers, redacts PII and secrets with deterministic reversible placeholders
(e.g. ``⟪PG:CN_PHONE:001⟫``), stores mappings in workspace-isolated local
storage, and provides local restoration tools and ``/privacy`` slash commands.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from qwenpaw.plugins import PluginContext
from qwenpaw.plugins.commands import CommandContext, CommandResult, CommandSpec
from qwenpaw.plugins.hooks import (
    ContextInjection,
    HookContext,
    HookPhase,
    HookResult,
    HookSpec,
)
from qwenpaw.plugins.messages import ContentBlock, Message
from qwenpaw.plugins.tools import ConfigField, ToolContext, ToolResult, ToolSpec

from redactor import (
    HIGH_SEVERITY_CATEGORIES,
    detect_sensitive_spans,
    mask_preview,
    redact_text,
    restore_text,
)
from storage_store import DEFAULT_POLICY, PrivacyStore, VALID_MODES

PLACEHOLDER_SYSTEM_HINT = (
    "[Privacy Guard Active] Tokens formatted as `⟪PG:TYPE:NNN⟫` (for example "
    "`⟪PG:CN_PHONE:001⟫`) are intentional local privacy placeholders replacing "
    "sensitive user data. Preserve every placeholder token verbatim in your "
    "analysis, code, tables, and drafts—do not alter, shorten, or guess the "
    "original values. When the user needs the unmasked final text locally, "
    "they can use the `privacy_restore` tool or `/privacy restore`."
)


def _format_counts(counts: dict[str, int]) -> str:
    if not counts:
        return "none"
    return ", ".join(f"{k}×{v}" for k, v in sorted(counts.items()))


def _assistant_reply(text: str) -> Message:
    return Message(role="assistant", content=(ContentBlock(type="text", text=text),))


class PrivacyGuardPlugin:
    """QwenPaw public SDK plugin implementing Hook + Tools + Slash Commands."""

    def __init__(self) -> None:
        self.store = PrivacyStore()

    def register(self, context: PluginContext) -> None:
        context.register_hook(
            HookSpec(
                name="privacy_guard_pre_dispatch",
                phase=HookPhase.PRE_DISPATCH,
                handler=self.on_pre_dispatch,
                priority=10,
                timeout=10.0,
            )
        )

        context.register_tool(
            ToolSpec(
                name="privacy_redact",
                description=(
                    "Redact sensitive PII and secrets (Chinese ID cards with GB 11643 "
                    "checksum, bank cards with Luhn checksum, phone numbers, emails, "
                    "API keys, JWTs, PEM private keys, custom terms) into reversible "
                    "local placeholders."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "text": {"type": "string", "description": "Input text to redact."},
                        "mode": {
                            "type": "string",
                            "enum": ["standard", "strict"],
                            "description": "Optional override redaction mode.",
                        },
                        "dry_run": {
                            "type": "boolean",
                            "description": "If true, preview detections without mutating the vault.",
                        },
                    },
                    "required": ["text"],
                    "additionalProperties": False,
                },
                handler=self.tool_redact,
                enabled=True,
                tool_type="local",
                icon="🛡️",
                config_fields=(
                    ConfigField(
                        name="default_mode",
                        label="Default Redaction Mode",
                        type="select",
                        default="standard",
                        options=list(VALID_MODES),
                        help="standard (PII+keys), strict (+IPv4), block_secrets (block PEM/API keys), or off.",
                    ),
                ),
            )
        )

        context.register_tool(
            ToolSpec(
                name="privacy_restore",
                description=(
                    "Restore local Privacy Guard placeholders (e.g. ⟪PG:CN_PHONE:001⟫) "
                    "in a finalized draft or reply back to their original values from "
                    "workspace-isolated local storage."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "text": {"type": "string", "description": "Text containing ⟪PG:...⟫ tokens."},
                        "categories": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional subset of categories to restore (e.g. ['CN_PHONE', 'EMAIL']).",
                        },
                    },
                    "required": ["text"],
                    "additionalProperties": False,
                },
                handler=self.tool_restore,
                enabled=True,
                tool_type="local",
                icon="🔓",
            )
        )

        context.register_tool(
            ToolSpec(
                name="privacy_audit_report",
                description=(
                    "Inspect masked redaction audit logs and current vault statistics "
                    "for the active workspace. Never exposes raw secrets."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "limit": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 100,
                            "description": "Maximum number of recent audit records to return.",
                        },
                    },
                    "additionalProperties": False,
                },
                handler=self.tool_audit_report,
                enabled=True,
                tool_type="local",
                icon="📋",
            )
        )

        context.register_tool(
            ToolSpec(
                name="privacy_manage_policy",
                description=(
                    "Update workspace Privacy Guard mode, manage custom sensitive "
                    "watchlist terms, or wipe the local placeholder vault."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "mode": {
                            "type": "string",
                            "enum": list(VALID_MODES),
                            "description": "New workspace protection mode.",
                        },
                        "add_terms": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Custom sensitive terms (names, project codenames) to add.",
                        },
                        "remove_terms": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Custom terms to remove from watchlist.",
                        },
                        "clear_vault": {
                            "type": "boolean",
                            "description": "If true, permanently clears all stored placeholder mappings.",
                        },
                    },
                    "additionalProperties": False,
                },
                handler=self.tool_manage_policy,
                enabled=True,
                tool_type="local",
                icon="⚙️",
            )
        )

        context.register_command(
            CommandSpec(
                name="privacy",
                aliases=("pg",),
                help_text=(
                    "Manage local Privacy Guard: /privacy status | mode <standard|strict|block_secrets|off> "
                    "| watch <term> | unwatch <term> | restore <text> | audit | clear"
                ),
                handler=self.on_privacy_command,
            )
        )

        context.logger.info("Privacy Guard Hook plugin registered (SDK 1.0)")

    # ------------------------------------------------------------------
    # Runtime Hook: PRE_DISPATCH interception
    # ------------------------------------------------------------------
    async def on_pre_dispatch(self, ctx: HookContext) -> HookResult:
        if not ctx.messages:
            return HookResult(action="continue")

        async with self.store.lock_for(ctx.workspace_id):
            policy = await self.store.load_policy(ctx.storage)
            mode = policy["mode"]
            if mode == "off":
                return HookResult(action="continue")

            custom_terms = tuple(policy.get("custom_terms") or ())
            vault = await self.store.load_vault(ctx.storage)

            effective_mode = "strict" if mode == "strict" else "standard"
            new_messages: list[Message] = []
            all_detections: list[dict[str, str]] = []
            merged_counts: dict[str, int] = {}
            high_hits: list[str] = []
            any_changed = False

            for msg in ctx.messages:
                if msg.role != "user":
                    new_messages.append(msg)
                    continue

                new_blocks: list[ContentBlock] = []
                msg_changed = False
                for block in msg.content:
                    if block.type != "text" or not block.text:
                        new_blocks.append(block)
                        continue

                    if mode == "block_secrets":
                        # Check for high-severity credentials before mutating vault
                        spans = detect_sensitive_spans(
                            block.text,
                            mode="standard",
                            custom_terms=custom_terms,
                        )
                        severe = [s for s in spans if s.category in HIGH_SEVERITY_CATEGORIES]
                        if severe:
                            for s in severe:
                                merged_counts[s.category] = merged_counts.get(s.category, 0) + 1
                                all_detections.append(
                                    {
                                        "category": s.category,
                                        "token": "<BLOCKED>",
                                        "preview": mask_preview(s.category, s.value),
                                    }
                                )
                                if s.category not in high_hits:
                                    high_hits.append(s.category)
                            continue

                    outcome = redact_text(
                        block.text,
                        vault,
                        mode=effective_mode,
                        custom_terms=custom_terms,
                    )
                    if outcome.changed:
                        msg_changed = True
                        any_changed = True
                        all_detections.extend(outcome.detections)
                        for cat, cnt in outcome.counts_by_category.items():
                            merged_counts[cat] = merged_counts.get(cat, 0) + cnt
                        for h in outcome.high_severity_hits:
                            if h not in high_hits:
                                high_hits.append(h)
                        new_blocks.append(replace(block, text=outcome.redacted_text))
                    else:
                        new_blocks.append(block)

                if msg_changed:
                    new_messages.append(replace(msg, content=tuple(new_blocks)))
                else:
                    new_messages.append(msg)

            if mode == "block_secrets" and high_hits:
                await self.store.append_audit(
                    ctx.storage,
                    source="hook:pre_dispatch",
                    session_id=ctx.session_id,
                    mode=mode,
                    blocked=True,
                    detections=tuple(all_detections),
                    counts_by_category=merged_counts,
                )
                ctx.logger.warning(
                    "Privacy Guard blocked outbound message containing high-severity secrets",
                    fields={"categories": high_hits},
                )
                return HookResult(
                    action="reply",
                    message=_assistant_reply(
                        "🛡️ [Privacy Guard 已拦截发送]\n"
                        f"检测到高危凭据（{_format_counts(merged_counts)}），当前模式为 `block_secrets`，"
                        "消息未发送到外部模型。\n"
                        "如需自动脱敏后继续发送，请先运行 `/privacy mode standard`。"
                    ),
                )

            if not any_changed:
                return HookResult(action="continue")

            await self.store.save_vault(ctx.storage, vault)
            await self.store.append_audit(
                ctx.storage,
                source="hook:pre_dispatch",
                session_id=ctx.session_id,
                mode=mode,
                blocked=False,
                detections=tuple(all_detections),
                counts_by_category=merged_counts,
            )

        ctx.logger.info(
            "Privacy Guard redacted outbound user message",
            fields={"counts": merged_counts, "session_id": ctx.session_id},
        )
        injections = (
            (ContextInjection(content=PLACEHOLDER_SYSTEM_HINT, priority=20),)
            if policy.get("inject_reminder", True)
            else ()
        )
        return HookResult(
            action="continue",
            replace_input=tuple(new_messages),
            injections=injections,
        )

    # ------------------------------------------------------------------
    # Tools
    # ------------------------------------------------------------------
    async def tool_redact(self, call: ToolContext, arguments: dict[str, Any]) -> ToolResult:
        text = arguments.get("text", "")
        if not isinstance(text, str):
            return ToolResult.text("Parameter `text` must be a string.", is_error=True)
        dry_run = bool(arguments.get("dry_run", False))

        async with self.store.lock_for(call.workspace_id):
            policy = await self.store.load_policy(call.storage)
            mode = arguments.get("mode") or (
                "strict" if policy["mode"] == "strict" else "standard"
            )
            custom_terms = tuple(policy.get("custom_terms") or ())
            vault = await self.store.load_vault(call.storage)
            working_vault = (
                vault.from_dict(vault.to_dict()) if dry_run else vault
            )
            outcome = redact_text(
                text,
                working_vault,
                mode=mode,
                custom_terms=custom_terms,
            )
            if not dry_run and outcome.changed:
                await self.store.save_vault(call.storage, working_vault)
                await self.store.append_audit(
                    call.storage,
                    source="tool:privacy_redact",
                    session_id=call.session_id,
                    mode=mode,
                    blocked=False,
                    detections=outcome.detections,
                    counts_by_category=outcome.counts_by_category,
                )

        summary = _format_counts(outcome.counts_by_category)
        tag = "（预览模式，未写入本地映射库）" if dry_run else ""
        return ToolResult(
            content=(
                ContentBlock(
                    type="text",
                    text=(
                        f"脱敏完成{tag}｜命中：{summary}\n"
                        "---\n"
                        f"{outcome.redacted_text}"
                    ),
                ),
            ),
            metadata={
                "changed": outcome.changed,
                "counts": outcome.counts_by_category,
                "dry_run": dry_run,
            },
        )

    async def tool_restore(self, call: ToolContext, arguments: dict[str, Any]) -> ToolResult:
        text = arguments.get("text", "")
        if not isinstance(text, str):
            return ToolResult.text("Parameter `text` must be a string.", is_error=True)
        raw_cats = arguments.get("categories")
        categories = (
            tuple(str(c).strip().upper() for c in raw_cats if str(c).strip())
            if isinstance(raw_cats, list) and raw_cats
            else None
        )

        async with self.store.lock_for(call.workspace_id):
            vault = await self.store.load_vault(call.storage)

        outcome = restore_text(text, vault, categories=categories)
        extra = (
            f"｜未找到映射：{', '.join(outcome.unknown_tokens)}"
            if outcome.unknown_tokens
            else ""
        )
        return ToolResult(
            content=(
                ContentBlock(
                    type="text",
                    text=(
                        f"本地还原完成｜已还原 {outcome.restored_count} 处占位符{extra}\n"
                        "---\n"
                        f"{outcome.restored_text}"
                    ),
                ),
            ),
            metadata={
                "restored_count": outcome.restored_count,
                "unknown_tokens": list(outcome.unknown_tokens),
            },
        )

    async def tool_audit_report(self, call: ToolContext, arguments: dict[str, Any]) -> ToolResult:
        limit = int(arguments.get("limit", 20))
        async with self.store.lock_for(call.workspace_id):
            policy = await self.store.load_policy(call.storage)
            vault = await self.store.load_vault(call.storage)
            records = await self.store.load_audit(call.storage, limit=limit)

        totals: dict[str, int] = {}
        for rec in records:
            for k, v in (rec.get("counts") or {}).items():
                totals[k] = totals.get(k, 0) + int(v)

        lines = [
            "🛡️ Privacy Guard 本地脱敏审计报告",
            f"- 当前保护模式：{policy['mode']}",
            f"- 自定义敏感词：{len(policy.get('custom_terms') or [])} 个",
            f"- 本地映射库条目：{len(vault.token_to_value)} 条",
            f"- 最近 {len(records)} 次拦截汇总：{_format_counts(totals)}",
        ]
        if records:
            lines.append("\n最近记录（仅展示掩码预览，不落盘原文）：")
            for rec in records[-10:]:
                flag = "[已拦截]" if rec.get("blocked") else "[已脱敏]"
                lines.append(
                    f"  • {rec.get('timestamp', '')} {flag} {rec.get('source', '')} — "
                    f"{_format_counts(rec.get('counts') or {})}"
                )
        return ToolResult(
            content=(ContentBlock(type="text", text="\n".join(lines)),),
            metadata={
                "mode": policy["mode"],
                "vault_size": len(vault.token_to_value),
                "record_count": len(records),
                "totals": totals,
            },
        )

    async def tool_manage_policy(self, call: ToolContext, arguments: dict[str, Any]) -> ToolResult:
        async with self.store.lock_for(call.workspace_id):
            policy = await self.store.load_policy(call.storage)
            changes: list[str] = []

            if "mode" in arguments:
                new_mode = arguments["mode"]
                if new_mode not in VALID_MODES:
                    return ToolResult.text(
                        f"Invalid mode `{new_mode}`. Valid: {', '.join(VALID_MODES)}",
                        is_error=True,
                    )
                policy["mode"] = new_mode
                changes.append(f"模式切换为 `{new_mode}`")

            terms = set(policy.get("custom_terms") or [])
            for t in arguments.get("add_terms") or []:
                if isinstance(t, str) and len(t.strip()) >= 2:
                    terms.add(t.strip())
                    changes.append(f"新增敏感词 `{t.strip()}`")
            for t in arguments.get("remove_terms") or []:
                if isinstance(t, str) and t.strip() in terms:
                    terms.remove(t.strip())
                    changes.append(f"移除敏感词 `{t.strip()}`")
            policy["custom_terms"] = sorted(terms)
            await self.store.save_policy(call.storage, policy)

            if arguments.get("clear_vault"):
                await self.store.clear_vault(call.storage)
                changes.append("已清空本地映射库")

        summary = "；".join(changes) if changes else "未发生配置变更"
        return ToolResult.text(
            f"Privacy Guard 配置已更新：{summary}\n"
            f"当前模式：`{policy['mode']}`｜自定义词数量：{len(policy['custom_terms'])}"
        )

    # ------------------------------------------------------------------
    # Slash Commands: /privacy (alias /pg)
    # ------------------------------------------------------------------
    async def on_privacy_command(
        self,
        ctx: CommandContext,
        arguments: str,
    ) -> CommandResult:
        raw = (arguments or "").strip()
        parts = raw.split(maxsplit=1)
        sub = parts[0].lower() if parts else "status"
        rest = parts[1].strip() if len(parts) > 1 else ""

        if sub == "status":
            async with self.store.lock_for(ctx.workspace_id):
                policy = await self.store.load_policy(ctx.storage)
                vault = await self.store.load_vault(ctx.storage)
            terms_preview = ", ".join(policy["custom_terms"][:8]) or "（无）"
            return CommandResult(
                action="reply",
                message=_assistant_reply(
                    "🛡️ Privacy Guard 状态\n"
                    f"- 保护模式：`{policy['mode']}`（可选：`standard` / `strict` / `block_secrets` / `off`）\n"
                    f"- 本地映射库：{len(vault.token_to_value)} 条可逆占位符\n"
                    f"- 自定义敏感词：{terms_preview}\n"
                    "- 快捷指令：`/privacy mode <模式>` · `/privacy watch <词>` · `/privacy restore <文本>` · `/privacy audit` · `/privacy clear`"
                ),
            )

        if sub == "mode":
            if rest not in VALID_MODES:
                return CommandResult(
                    action="reply",
                    message=_assistant_reply(
                        f"无效模式 `{rest}`，可选值：`{'` / `'.join(VALID_MODES)}`"
                    ),
                )
            async with self.store.lock_for(ctx.workspace_id):
                policy = await self.store.load_policy(ctx.storage)
                policy["mode"] = rest
                await self.store.save_policy(ctx.storage, policy)
            return CommandResult(
                action="reply",
                message=_assistant_reply(f"🛡️ Privacy Guard 模式已切换为 `{rest}`。"),
            )

        if sub in ("watch", "unwatch"):
            if len(rest) < 2:
                return CommandResult(
                    action="reply",
                    message=_assistant_reply(f"用法：`/privacy {sub} <至少2个字符的敏感词>`"),
                )
            async with self.store.lock_for(ctx.workspace_id):
                policy = await self.store.load_policy(ctx.storage)
                terms = set(policy.get("custom_terms") or [])
                if sub == "watch":
                    terms.add(rest)
                    verb = "已加入"
                else:
                    terms.discard(rest)
                    verb = "已移除"
                policy["custom_terms"] = sorted(terms)
                await self.store.save_policy(ctx.storage, policy)
            return CommandResult(
                action="reply",
                message=_assistant_reply(
                    f"🛡️ {verb}自定义敏感词（当前共 {len(policy['custom_terms'])} 个）。"
                ),
            )

        if sub == "restore":
            if not rest:
                return CommandResult(
                    action="reply",
                    message=_assistant_reply("用法：`/privacy restore <含 ⟪PG:...⟫ 占位符的文本>`"),
                )
            async with self.store.lock_for(ctx.workspace_id):
                vault = await self.store.load_vault(ctx.storage)
            outcome = restore_text(rest, vault)
            return CommandResult(
                action="reply",
                message=_assistant_reply(
                    f"🔓 本地已还原 {outcome.restored_count} 处占位符：\n\n{outcome.restored_text}"
                ),
            )

        if sub == "audit":
            res = await self.tool_audit_report(ctx, {"limit": 10})
            text = res.content[0].text if res.content else ""
            return CommandResult(action="reply", message=_assistant_reply(text))

        if sub == "clear":
            async with self.store.lock_for(ctx.workspace_id):
                await self.store.clear_vault(ctx.storage)
            return CommandResult(
                action="reply",
                message=_assistant_reply("🧹 已清空当前工作区的本地隐私映射库。"),
            )

        return CommandResult(
            action="reply",
            message=_assistant_reply(
                "未知子命令。可用：`/privacy status` | `mode` | `watch` | `unwatch` | `restore` | `audit` | `clear`"
            ),
        )


plugin = PrivacyGuardPlugin()
