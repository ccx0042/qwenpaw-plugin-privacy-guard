# -*- coding: utf-8 -*-
"""SDK 1.0 contract, concurrency, and static compliance tests for Privacy Guard Hook.

Runs cleanly with pure Python stdlib (even when QwenPaw host is not installed)
by injecting lightweight SDK-identical dataclasses into sys.modules when needed,
and automatically uses the real installed ``qwenpaw.plugins`` package if present.
"""

from __future__ import annotations

import ast
import asyncio
from dataclasses import dataclass, field
from enum import Enum
import json
import os
from pathlib import Path
import sys
import types
import unittest

PLUGIN_DIR = Path(__file__).resolve().parent.parent


def _install_sdk_shim_if_needed() -> None:
    try:
        import qwenpaw.plugins  # noqa: F401
        return
    except ImportError:
        pass

    qwenpaw_mod = types.ModuleType("qwenpaw")
    plugins_mod = types.ModuleType("qwenpaw.plugins")
    messages_mod = types.ModuleType("qwenpaw.plugins.messages")
    tools_mod = types.ModuleType("qwenpaw.plugins.tools")
    hooks_mod = types.ModuleType("qwenpaw.plugins.hooks")
    commands_mod = types.ModuleType("qwenpaw.plugins.commands")

    @dataclass(frozen=True)
    class ContentBlock:
        type: str = "text"
        text: str = ""
        metadata: dict = field(default_factory=dict)
        attributes: dict = field(default_factory=dict)

    @dataclass(frozen=True)
    class Message:
        role: str
        content: tuple = ()
        name: str = ""
        metadata: dict = field(default_factory=dict)
        attributes: dict = field(default_factory=dict)

    @dataclass(frozen=True)
    class ToolResult:
        content: tuple = ()
        is_error: bool = False
        metadata: dict = field(default_factory=dict)

        @classmethod
        def text(cls, text: str, *, is_error: bool = False):
            return cls((ContentBlock(text=text),), is_error=is_error)

    @dataclass(frozen=True)
    class ToolSpec:
        name: str
        description: str
        input_schema: dict
        handler: object
        enabled: bool = False
        tool_type: str = "network"
        target_param: str = ""
        icon: str = "🔧"
        config_fields: tuple = ()
        timeout: float | None = None

    class ConfigField(dict):
        pass

    @dataclass(frozen=True)
    class ToolContext:
        plugin_id: str
        generation: int
        workspace_id: str
        session_id: str
        config: object
        storage: object
        media: object = None
        resources: object = None
        logger: object = None

    class HookPhase(str, Enum):
        PRE_DISPATCH = "pre_dispatch"
        POST_DISPATCH = "post_dispatch"
        PRE_AGENT_BUILD = "pre_agent_build"
        POST_AGENT_BUILD = "post_agent_build"
        PRE_EXECUTE = "pre_execute"
        POST_RESPONSE = "post_response"
        ON_ERROR = "on_error"
        FINALLY = "finally"

    @dataclass(frozen=True)
    class ContextInjection:
        content: str
        priority: int = 100

    @dataclass(frozen=True)
    class HookContext(ToolContext):
        phase: HookPhase = HookPhase.PRE_DISPATCH
        messages: tuple = ()
        error: str | None = None

    @dataclass(frozen=True)
    class HookResult:
        action: str = "continue"
        message: object = None
        replace_input: tuple | None = None
        injections: tuple = ()

    @dataclass(frozen=True)
    class HookSpec:
        name: str
        phase: HookPhase
        handler: object
        priority: int = 100
        before: tuple = ()
        after: tuple = ()
        timeout: float | None = 30.0

    @dataclass(frozen=True)
    class CommandContext(ToolContext):
        messages: tuple = ()

    @dataclass(frozen=True)
    class CommandResult:
        action: str = "continue"
        message: object = None
        messages: tuple = ()

    @dataclass(frozen=True)
    class CommandSpec:
        name: str
        handler: object
        aliases: tuple = ()
        help_text: str = ""
        control: bool = False

    class PluginContext:
        pass

    messages_mod.ContentBlock = ContentBlock
    messages_mod.Message = Message
    tools_mod.ToolResult = ToolResult
    tools_mod.ToolSpec = ToolSpec
    tools_mod.ToolContext = ToolContext
    tools_mod.ConfigField = ConfigField
    hooks_mod.HookPhase = HookPhase
    hooks_mod.ContextInjection = ContextInjection
    hooks_mod.HookContext = HookContext
    hooks_mod.HookResult = HookResult
    hooks_mod.HookSpec = HookSpec
    commands_mod.CommandContext = CommandContext
    commands_mod.CommandResult = CommandResult
    commands_mod.CommandSpec = CommandSpec
    plugins_mod.PluginContext = PluginContext

    sys.modules["qwenpaw"] = qwenpaw_mod
    sys.modules["qwenpaw.plugins"] = plugins_mod
    sys.modules["qwenpaw.plugins.messages"] = messages_mod
    sys.modules["qwenpaw.plugins.tools"] = tools_mod
    sys.modules["qwenpaw.plugins.hooks"] = hooks_mod
    sys.modules["qwenpaw.plugins.commands"] = commands_mod


class _MemoryStorage:
    def __init__(self) -> None:
        self._files: dict[str, str] = {}

    async def aread_json(self, name: str, default=None):
        if name not in self._files:
            return default
        return json.loads(self._files[name])

    async def awrite_json(self, name: str, value) -> None:
        self._files[name] = json.dumps(value, ensure_ascii=False)

    async def adelete(self, name: str) -> None:
        self._files.pop(name, None)


class _DummyLogger:
    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []

    def info(self, msg: str, **kwargs) -> None:
        self.events.append(("info", msg))

    def warning(self, msg: str, **kwargs) -> None:
        self.events.append(("warning", msg))


class _FakePluginContext:
    def __init__(self) -> None:
        self.hooks = {}
        self.tools = {}
        self.commands = {}
        self.logger = _DummyLogger()

    def register_hook(self, spec) -> None:
        self.hooks[spec.name] = spec

    def register_tool(self, spec) -> None:
        self.tools[spec.name] = spec

    def register_command(self, spec) -> None:
        self.commands[spec.name] = spec


_install_sdk_shim_if_needed()
if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

import main as plugin_main  # noqa: E402
from qwenpaw.plugins.commands import CommandContext  # noqa: E402
from qwenpaw.plugins.hooks import HookContext, HookPhase  # noqa: E402
from qwenpaw.plugins.messages import ContentBlock, Message  # noqa: E402
from qwenpaw.plugins.tools import ToolContext  # noqa: E402


class TestPluginComplianceAndContract(unittest.TestCase):
    def test_manifest_and_zero_forbidden_imports(self):
        manifest = json.loads((PLUGIN_DIR / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["id"], "privacy-guard-hook")
        self.assertEqual(manifest["entry"]["backend"], "main.py")
        self.assertEqual(manifest["sdk"]["version"], "1.0.0")
        for cap in ("hooks", "tools", "commands", "storage", "messages", "logging"):
            self.assertIn(cap, manifest["sdk"]["capabilities"])

        # AST scan all plugin Python files to guarantee zero private/internal qwenpaw imports
        for py_file in (PLUGIN_DIR / "main.py", PLUGIN_DIR / "redactor.py", PLUGIN_DIR / "storage_store.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    self.assertFalse(
                        node.module.startswith("qwenpaw.app"),
                        f"Forbidden internal import {node.module} in {py_file.name}",
                    )
                    if node.module.startswith("qwenpaw.plugins."):
                        sub = node.module.split(".")[2]
                        self.assertFalse(sub.startswith("_"), f"Private SDK import {node.module}")

    def test_registration_hook_tools_and_commands_end_to_end(self):
        async def run():
            reg_ctx = _FakePluginContext()
            plugin_main.plugin.register(reg_ctx)

            self.assertIn("privacy_guard_pre_dispatch", reg_ctx.hooks)
            self.assertEqual(reg_ctx.hooks["privacy_guard_pre_dispatch"].phase, HookPhase.PRE_DISPATCH)
            self.assertEqual(
                set(reg_ctx.tools.keys()),
                {"privacy_redact", "privacy_restore", "privacy_audit_report", "privacy_manage_policy"},
            )
            self.assertIn("privacy", reg_ctx.commands)

            storage = _MemoryStorage()
            logger = _DummyLogger()

            # 1. User adds a custom sensitive term via /privacy watch
            cmd_ctx = CommandContext(
                plugin_id="privacy-guard-hook",
                generation=1,
                workspace_id="ws-alpha",
                session_id="sess-1",
                config={},
                storage=storage,
                logger=logger,
            )
            r_watch = await reg_ctx.commands["privacy"].handler(cmd_ctx, "watch 星海保密项目")
            self.assertEqual(r_watch.action, "reply")
            self.assertIn("已加入", r_watch.message.content[0].text)

            # 2. PRE_DISPATCH hook intercepts outbound user message
            user_msg = Message(
                role="user",
                content=(
                    ContentBlock(
                        type="text",
                        text="帮我润色发给客户的邮件：星海保密项目负责人手机 13812345678，邮箱 boss@acme.cn。",
                    ),
                ),
            )
            hook_ctx = HookContext(
                plugin_id="privacy-guard-hook",
                generation=1,
                workspace_id="ws-alpha",
                session_id="sess-1",
                config={},
                storage=storage,
                logger=logger,
                phase=HookPhase.PRE_DISPATCH,
                messages=(user_msg,),
            )
            hook_res = await reg_ctx.hooks["privacy_guard_pre_dispatch"].handler(hook_ctx)
            self.assertEqual(hook_res.action, "continue")
            self.assertIsNotNone(hook_res.replace_input)
            self.assertEqual(len(hook_res.injections), 1)
            redacted = hook_res.replace_input[0].content[0].text
            self.assertNotIn("13812345678", redacted)
            self.assertNotIn("boss@acme.cn", redacted)
            self.assertNotIn("星海保密项目", redacted)
            self.assertIn("⟪PG:CN_PHONE:001⟫", redacted)
            self.assertIn("⟪PG:EMAIL:001⟫", redacted)
            self.assertIn("⟪PG:CUSTOM:001⟫", redacted)

            # Verify audit log does NOT contain raw phone/email
            raw_audit = await storage.aread_json("privacy_audit.json", [])
            serialized_audit = json.dumps(raw_audit, ensure_ascii=False)
            self.assertNotIn("13812345678", serialized_audit)
            self.assertNotIn("boss@acme.cn", serialized_audit)

            # 3. Restore LLM draft via privacy_restore tool
            tool_ctx = ToolContext(
                plugin_id="privacy-guard-hook",
                generation=1,
                workspace_id="ws-alpha",
                session_id="sess-1",
                config={},
                storage=storage,
                logger=logger,
            )
            restore_res = await reg_ctx.tools["privacy_restore"].handler(
                tool_ctx,
                {"text": "您好，关于⟪PG:CUSTOM:001⟫，请联系 ⟪PG:CN_PHONE:001⟫ 或 ⟪PG:EMAIL:001⟫。"},
            )
            self.assertFalse(restore_res.is_error)
            self.assertEqual(restore_res.metadata["restored_count"], 3)
            self.assertIn("13812345678", restore_res.content[0].text)
            self.assertIn("星海保密项目", restore_res.content[0].text)

            # 4. Switch to block_secrets mode and ensure API key short-circuits before model dispatch
            await reg_ctx.commands["privacy"].handler(cmd_ctx, "mode block_secrets")
            secret_msg = Message(
                role="user",
                content=(ContentBlock(type="text", text="帮我排查这个 Key: sk-proj-AbCdEfGh1234567890XyZ999"),),
            )
            block_ctx = HookContext(
                plugin_id="privacy-guard-hook",
                generation=1,
                workspace_id="ws-alpha",
                session_id="sess-1",
                config={},
                storage=storage,
                logger=logger,
                phase=HookPhase.PRE_DISPATCH,
                messages=(secret_msg,),
            )
            block_res = await reg_ctx.hooks["privacy_guard_pre_dispatch"].handler(block_ctx)
            self.assertEqual(block_res.action, "reply")
            self.assertIn("已拦截发送", block_res.message.content[0].text)

            # 5. Audit report tool works
            audit_res = await reg_ctx.tools["privacy_audit_report"].handler(tool_ctx, {"limit": 10})
            self.assertEqual(audit_res.metadata["record_count"], 2)

            # 6. Clear vault via /privacy clear
            clear_res = await reg_ctx.commands["privacy"].handler(cmd_ctx, "clear")
            self.assertIn("已清空", clear_res.message.content[0].text)

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
