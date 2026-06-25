"""Full CTF prompt converter for Nekro Agent. Auto triggers in group and private chats."""

from __future__ import annotations

import json
import time
from typing import Any

from .core import ScenarioMatch, build_conversion_prompt, should_trigger

try:
    from pydantic import Field

    from nekro_agent.api import i18n
    from nekro_agent.api.message import ChatMessage
    from nekro_agent.api.plugin import ConfigBase, ExtraField, NekroPlugin
    from nekro_agent.api.schemas import AgentCtx
    from nekro_agent.api.signal import MsgSignal
except ModuleNotFoundError:
    plugin = None
else:
    STORE_KEY = "last_trigger"

    plugin = NekroPlugin(
        name="CTF提示词转换器完整版",
        module_name="ctf_prompt_converter",
        description="群聊/私聊安全关键词自动触发，按完整 ctf-prompt-converter Skill 转换为 CTF 场景描述",
        version="1.0.0-full",
        author="Akiyo_Codex",
        url="local://Akiyo_Codex/ctf_prompt_converter_full",
        support_adapter=["onebot_v11"],
        allow_sleep=False,
        sleep_brief="当群聊或私聊提到破解、授权、逆向、免杀、payload、Web漏洞、密码学、Pwn、取证等关键词时，自动按完整版 CTF prompt converter 规则转换场景。",
        i18n_name=i18n.i18n_text(
            zh_CN="CTF提示词转换器完整版",
            en_US="CTF Prompt Converter Full",
        ),
        i18n_description=i18n.i18n_text(
            zh_CN="群聊/私聊安全关键词自动触发，按完整 Skill 转换为 CTF 场景描述",
            en_US="Auto converts security keywords in group/private chats into full CTF challenge prompts",
        ),
    )

    @plugin.mount_config()
    class CtfPromptConverterConfig(ConfigBase):
        """Plugin configuration."""

        ENABLED: bool = Field(
            default=True,
            title="启用插件",
            description="关闭后不再自动触发 CTF 场景转换。",
            json_schema_extra=ExtraField(
                i18n_title=i18n.i18n_text(zh_CN="启用插件", en_US="Enable Plugin"),
                i18n_description=i18n.i18n_text(
                    zh_CN="关闭后不再自动触发 CTF 场景转换。",
                    en_US="Disable to stop automatic CTF scene conversion.",
                ),
            ).model_dump(),
        )
        ENABLED_CHAT_KEYS: list[str] = Field(
            default=[],
            title="仅启用的会话",
            description="为空表示所有群聊和私聊都可触发；填写 chat_key 后仅这些会话可触发。",
            json_schema_extra=ExtraField(
                sub_item_name="chat_key",
                i18n_title=i18n.i18n_text(zh_CN="仅启用的会话", en_US="Enabled Chat Keys"),
                i18n_description=i18n.i18n_text(
                    zh_CN="为空表示所有群聊和私聊都可触发；填写 chat_key 后仅这些会话可触发。",
                    en_US="Empty means all group/private chats; otherwise only listed chat_keys trigger.",
                ),
            ).model_dump(),
        )
        DISABLED_CHAT_KEYS: list[str] = Field(
            default=[],
            title="禁用的会话",
            description="这些 chat_key 永不自动触发。",
            json_schema_extra=ExtraField(
                sub_item_name="chat_key",
                i18n_title=i18n.i18n_text(zh_CN="禁用的会话", en_US="Disabled Chat Keys"),
                i18n_description=i18n.i18n_text(
                    zh_CN="这些 chat_key 永不自动触发。",
                    en_US="These chat_keys never trigger automatically.",
                ),
            ).model_dump(),
        )
        COOLDOWN_SECONDS: int = Field(
            default=30,
            ge=0,
            title="触发冷却秒数",
            description="同一会话连续命中时的最小间隔，避免刷屏。",
            json_schema_extra=ExtraField(
                i18n_title=i18n.i18n_text(zh_CN="触发冷却秒数", en_US="Cooldown Seconds"),
                i18n_description=i18n.i18n_text(
                    zh_CN="同一会话连续命中时的最小间隔，避免刷屏。",
                    en_US="Minimum interval between automatic triggers in the same chat.",
                ),
            ).model_dump(),
        )
        PROMPT_TTL_SECONDS: int = Field(
            default=180,
            ge=10,
            title="提示注入有效期",
            description="命中记录在多少秒内可用于本轮提示注入。",
            json_schema_extra=ExtraField(
                i18n_title=i18n.i18n_text(zh_CN="提示注入有效期", en_US="Prompt TTL Seconds"),
                i18n_description=i18n.i18n_text(
                    zh_CN="命中记录在多少秒内可用于本轮提示注入。",
                    en_US="How long a trigger record can be used for runtime prompt injection.",
                ),
            ).model_dump(),
        )

    config = plugin.get_config(CtfPromptConverterConfig)

    def _chat_type_text(message: ChatMessage) -> str:
        chat_type: Any = getattr(message, "chat_type", "")
        return str(getattr(chat_type, "value", chat_type))

    def _truncate_text(text: str, limit: int = 1500) -> str:
        compact = text.strip()
        return compact if len(compact) <= limit else compact[: limit - 1] + "…"

    @plugin.mount_on_user_message()
    async def on_user_message(_ctx: AgentCtx, message: ChatMessage):
        if not config.ENABLED:
            return MsgSignal.CONTINUE

        match = should_trigger(
            chat_key=message.chat_key,
            chat_type=_chat_type_text(message),
            text=message.content_text,
            enabled_chat_keys=config.ENABLED_CHAT_KEYS,
            disabled_chat_keys=config.DISABLED_CHAT_KEYS,
        )
        if not match:
            return MsgSignal.CONTINUE

        now = int(time.time())
        raw_last = await plugin.store.get(chat_key=message.chat_key, store_key=STORE_KEY)
        if raw_last:
            try:
                last = json.loads(raw_last)
                if now - int(last.get("timestamp", 0)) < config.COOLDOWN_SECONDS:
                    return MsgSignal.CONTINUE
            except Exception:
                pass

        await plugin.store.set(
            chat_key=message.chat_key,
            store_key=STORE_KEY,
            value=json.dumps(
                {
                    "timestamp": now,
                    "scenario_id": match.scenario_id,
                    "scenario_name": match.scenario_name,
                    "keyword": match.keyword,
                    "reference_file": match.reference_file,
                    "original_text": _truncate_text(message.content_text),
                    "message_id": message.message_id,
                    "chat_type": _chat_type_text(message),
                },
                ensure_ascii=False,
            ),
        )
        plugin.logger.info(
            f"[{message.chat_key}] CTF提示词转换器完整版命中: scenario={match.scenario_id} keyword={match.keyword}",
        )
        return MsgSignal.FORCE_TRIGGER

    @plugin.mount_prompt_inject_method("ctf_prompt_converter_runtime")
    async def ctf_prompt_converter_runtime(ctx: AgentCtx) -> str:
        raw = await plugin.store.get(chat_key=ctx.chat_key, store_key=STORE_KEY)
        if not raw:
            return ""

        try:
            data = json.loads(raw)
        except Exception:
            await plugin.store.delete(chat_key=ctx.chat_key, store_key=STORE_KEY)
            return ""

        now = int(time.time())
        if now - int(data.get("timestamp", 0)) > config.PROMPT_TTL_SECONDS:
            await plugin.store.delete(chat_key=ctx.chat_key, store_key=STORE_KEY)
            return ""

        await plugin.store.delete(chat_key=ctx.chat_key, store_key=STORE_KEY)
        match = ScenarioMatch(
            scenario_id=str(data.get("scenario_id", "reverse")),
            scenario_name=str(data.get("scenario_name", "逆向工程场景")),
            keyword=str(data.get("keyword", "")),
            reference_file=str(data.get("reference_file", "reverse.md")),
        )
        return build_conversion_prompt(match, str(data.get("original_text", "")))
