from __future__ import annotations

import logging
from typing import cast

from scam_guard.adapters.base import IncomingEvent, InlineButton, OutgoingReply
from scam_guard.core.detection.guardrails import GuardrailFilter
from scam_guard.core.knowledge.loader import KnowledgeBase
from scam_guard.core.schemas import Language, SimulationProgress, UserPreferences
from scam_guard.core.service import ScamGuardService
from scam_guard.core.simulator.engine import SimulatorError

logger = logging.getLogger("scam_guard.router")

_SIGNS_PER_PAGE = 6


class EventRouter:
    """Platform-agnostic dialog and passive-check router shared across messengers."""

    def __init__(
        self,
        service: ScamGuardService,
        kb: KnowledgeBase,
        webapp_url: str | None = None,
        guardrails: GuardrailFilter | None = None,
    ) -> None:
        self._service = service
        self._kb = kb
        self._webapp_url = webapp_url
        self._guardrails = guardrails or GuardrailFilter()
        self._menu_actions = self._build_menu_text_map()

    @property
    def kb(self) -> KnowledgeBase:
        """Expose validated knowledge base for localized adapter messages."""
        return self._kb

    def _build_menu_text_map(self) -> dict[str, str]:
        mapping: dict[str, str] = {}
        for lang in ("fr", "ru"):
            typed_lang = cast(Language, lang)
            mapping[self._kb.t("menu_train", typed_lang)] = "train"
            mapping[self._kb.t("menu_signs", typed_lang)] = "signs"
            mapping[self._kb.t("menu_settings", typed_lang)] = "settings"
        return mapping

    async def handle_event(self, event: IncomingEvent) -> OutgoingReply | None:
        """Route a normalized command, callback, menu tap, or passive message."""
        if event.callback_data is not None:
            return await self._handle_callback(event)

        if event.command is not None:
            return await self._handle_command(event)

        if event.text is not None:
            if not event.is_group:
                menu_action = self._menu_actions.get(event.text.strip())
                if menu_action is not None:
                    return await self._handle_menu_action(event, menu_action)
            return await self._handle_passive_message(event)

        return None

    async def _handle_command(self, event: IncomingEvent) -> OutgoingReply | None:
        cmd = (event.command or "").lower()
        if event.is_group and cmd in ("start", "help"):
            user = await self._service.get_or_create_user(event.platform, event.raw_user_id)
            text = self._kb.t("group_activation_notice", user.lang)
            if cmd == "help":
                text = f"{text}\n\n{self._kb.t('help_text', user.lang)}"
            return OutgoingReply(text=text)

        if cmd == "start":
            arg = (event.deep_link_arg or "").strip().lower()
            if arg in ("fr", "ru"):
                lang = cast(Language, arg)
                user = await self._service.get_or_create_user(
                    event.platform, event.raw_user_id, default_lang=lang
                )
                if user.lang != lang:
                    user = await self._service.set_language(user.user_hash, lang)
                return self._build_consent_reply(user.lang)

            await self._service.get_or_create_user(event.platform, event.raw_user_id)
            return OutgoingReply(
                text=f"{self._kb.t('choose_language', 'ru')}\n{self._kb.t('choose_language', 'fr')}",
                buttons=[
                    [
                        InlineButton(text="🇷🇺 Русский", callback_data="lang:ru"),
                        InlineButton(text="🇫🇷 Français", callback_data="lang:fr"),
                    ]
                ],
            )

        user = await self._service.get_or_create_user(event.platform, event.raw_user_id)
        if cmd == "help":
            return OutgoingReply(text=self._kb.t("help_text", user.lang))
        if cmd in ("train", "sim"):
            return await self._build_scenario_list_reply(user.lang)
        if cmd == "signs":
            return await self._build_signs_page_reply(user.lang, page=0, edit_message=False)
        if cmd == "settings":
            return self._build_settings_reply(user, edit_message=False)
        if cmd == "menu":
            return self._build_main_menu_reply(
                self._kb.t("menu_ready", user.lang), user.lang, event.platform, event.is_group
            )
        return None

    async def _handle_menu_action(self, event: IncomingEvent, action: str) -> OutgoingReply:
        user = await self._service.get_or_create_user(event.platform, event.raw_user_id)
        if action == "train":
            return await self._build_scenario_list_reply(user.lang)
        if action == "signs":
            return await self._build_signs_page_reply(user.lang, page=0, edit_message=False)
        return self._build_settings_reply(user, edit_message=False)

    async def _handle_callback(self, event: IncomingEvent) -> OutgoingReply | None:
        data = event.callback_data or ""
        user = await self._service.get_or_create_user(event.platform, event.raw_user_id)

        if data.startswith("lang:"):
            raw_lang = data.split(":", 1)[1]
            if raw_lang not in ("fr", "ru"):
                return None
            lang = cast(Language, raw_lang)
            user = await self._service.set_language(user.user_hash, lang)
            if not user.consent_given:
                return self._build_consent_reply(user.lang)
            return self._build_settings_reply(user, edit_message=True)

        if data == "consent:accept":
            user = await self._service.grant_consent(user.user_hash)
            return self._build_main_menu_reply(
                self._kb.t("consent_saved", user.lang),
                user.lang,
                event.platform,
                event.is_group,
            )

        if data.startswith("details:"):
            return self._build_details_reply(data.split(":", 1)[1], user.lang)

        if data == "sim_list":
            return await self._build_scenario_list_reply(user.lang)

        if data.startswith("sim_start:"):
            scenario_id = data.split(":", 1)[1]
            try:
                progress = await self._service.start_simulation(
                    scenario_id, user.lang, user_hash=user.user_hash
                )
            except SimulatorError:
                logger.warning("invalid_sim_start")
                return None
            return self._build_simulation_reply(progress, user.lang, edit_message=False)

        if data.startswith("sim_ans:"):
            rest = data[len("sim_ans:") :]
            if ":" not in rest:
                return None
            session_id, choice_id = rest.split(":", 1)
            try:
                progress = await self._service.answer_simulation(
                    session_id, choice_id, user_hash=user.user_hash
                )
            except SimulatorError:
                logger.warning("invalid_sim_answer")
                return None
            return self._build_simulation_reply(progress, user.lang, edit_message=True)

        if data.startswith("signs_list:"):
            raw_page = data.split(":", 1)[1]
            try:
                page = int(raw_page)
            except ValueError:
                page = 0
            return await self._build_signs_page_reply(user.lang, page=page, edit_message=True)

        if data.startswith("settings:"):
            return await self._handle_settings_callback(event, user, data.split(":", 1)[1])

        return None

    async def _handle_settings_callback(
        self,
        event: IncomingEvent,
        user: UserPreferences,
        action: str,
    ) -> OutgoingReply | None:
        if action == "menu":
            return self._build_settings_reply(user, edit_message=True)
        if action == "pause":
            updated = await self._service.toggle_pause(user.user_hash)
            return self._build_settings_reply(updated, edit_message=True)
        if action == "reminders":
            updated = await self._service.toggle_reminders(user.user_hash, event.raw_chat_id)
            return self._build_settings_reply(updated, edit_message=True)
        if action == "lang":
            next_lang: Language = "fr" if user.lang == "ru" else "ru"
            updated = await self._service.set_language(user.user_hash, next_lang)
            return self._build_settings_reply(updated, edit_message=True)
        if action == "mydata":
            return OutgoingReply(
                text=self._kb.t("my_data_summary", user.lang),
                buttons=[
                    [InlineButton(text=self._kb.t("btn_back", user.lang), callback_data="settings:menu")]
                ],
                edit_message=True,
            )
        if action == "delete":
            lang = user.lang
            await self._service.delete_my_data(user.user_hash)
            return OutgoingReply(text=self._kb.t("data_deleted", lang), edit_message=True)
        if action == "back":
            return self._build_main_menu_reply(
                self._kb.t("menu_ready", user.lang),
                user.lang,
                event.platform,
                event.is_group,
            )
        return None

    async def _handle_passive_message(self, event: IncomingEvent) -> OutgoingReply | None:
        text = event.text or ""
        result = await self._service.analyze_passive_message(
            platform=event.platform,
            raw_user_id=event.raw_user_id,
            raw_chat_id=event.raw_chat_id,
            is_group=event.is_group,
            text=text,
        )
        if result.silence or not result.detected_signs:
            return None

        user = await self._service.get_user_by_hash(
            self._service.hash_user(event.platform, event.raw_user_id)
        )
        lang: Language = user.lang if user is not None else "ru"

        sign_indices = {sign.id: idx for idx, sign in enumerate(self._kb.list_signs())}
        indices = ",".join(
            str(sign_indices[s.sign_id])
            for s in result.detected_signs
            if s.sign_id in sign_indices
        )
        primary_scenario = result.detected_signs[0].recommended_scenario_id

        summary = result.neutral_summary or self._kb.t("alert_fallback_safe", lang)
        buttons: list[list[InlineButton]] = [
            [
                InlineButton(
                    text=self._kb.t("alert_btn_details", lang),
                    callback_data=f"details:{indices}",
                ),
                InlineButton(
                    text=self._kb.t("alert_btn_practice", lang),
                    callback_data=f"sim_start:{primary_scenario}",
                ),
            ]
        ]
        return OutgoingReply(text=summary, buttons=buttons)

    def _build_consent_reply(self, lang: Language) -> OutgoingReply:
        text = f"{self._kb.t('welcome_title', lang)}\n\n{self._kb.t('consent_prompt', lang)}"
        return OutgoingReply(
            text=text,
            buttons=[
                [InlineButton(text=self._kb.t("btn_activate", lang), callback_data="consent:accept")]
            ],
        )

    def _build_main_menu_reply(
        self,
        text: str,
        lang: Language,
        platform: str,
        is_group: bool = False,
    ) -> OutgoingReply:
        keyboard = [
            [self._kb.t("menu_train", lang), self._kb.t("menu_signs", lang)],
            [self._kb.t("menu_settings", lang)],
        ]
        keyboard_web_app: tuple[str, str] | None = None
        if self._webapp_url and platform == "telegram" and not is_group:
            keyboard_web_app = (self._kb.t("menu_miniapp", lang), self._webapp_url)
        return OutgoingReply(
            text=text,
            keyboard_buttons=keyboard,
            keyboard_web_app=keyboard_web_app,
        )

    def _build_details_reply(self, indices_csv: str, lang: Language) -> OutgoingReply | None:
        all_signs = self._kb.list_signs()
        selected = []
        for token in indices_csv.split(","):
            token = token.strip()
            if not token:
                continue
            try:
                idx = int(token)
            except ValueError:
                continue
            if 0 <= idx < len(all_signs):
                selected.append(all_signs[idx])
        if not selected:
            return None

        blocks = [f"• {sign.name[lang]}\n{sign.full_explanation[lang]}" for sign in selected]
        raw_text = "\n\n".join(blocks)
        text = self._guardrails.validate_and_sanitize(
            raw_text,
            self._kb.t("alert_fallback_safe", lang),
            lang,
        )
        return OutgoingReply(
            text=text,
            buttons=[
                [
                    InlineButton(
                        text=self._kb.t("alert_btn_practice", lang),
                        callback_data=f"sim_start:{selected[0].recommended_scenario_id}",
                    )
                ]
            ],
        )

    async def _build_scenario_list_reply(self, lang: Language) -> OutgoingReply:
        scenarios = await self._service.list_scenarios(lang)
        buttons = [
            [InlineButton(text=sc.title, callback_data=f"sim_start:{sc.id}")]
            for sc in scenarios
        ]
        return OutgoingReply(text=self._kb.t("sim_choose_scenario", lang), buttons=buttons)

    def _build_simulation_reply(
        self,
        progress: SimulationProgress,
        lang: Language,
        edit_message: bool,
    ) -> OutgoingReply:
        if not progress.completed and progress.current_step is not None:
            step = progress.current_step
            parts: list[str] = []
            if progress.last_feedback:
                parts.append(progress.last_feedback)
            parts.append(f"{step.step_index + 1}/{step.total_steps}\n\n{step.speaker_message}")
            buttons = [
                [
                    InlineButton(
                        text=choice.label,
                        callback_data=f"sim_ans:{progress.session_id}:{choice.id}",
                    )
                ]
                for choice in step.choices
            ]
            return OutgoingReply(
                text="\n\n".join(parts),
                buttons=buttons,
                edit_message=edit_message,
            )

        summary_parts: list[str] = []
        if progress.last_feedback:
            summary_parts.append(progress.last_feedback)
        summary_parts.append(
            self._kb.t(
                "sim_score_summary",
                lang,
                score=progress.score or 0,
                max_score=progress.max_score or 0,
            )
        )
        if not progress.missed_signs:
            summary_parts.append(self._kb.t("sim_perfect", lang))
        else:
            missed_lines = [self._kb.t("sim_missed_header", lang)]
            for sign in progress.missed_signs:
                missed_lines.append(f"• {sign.name[lang]} — {sign.short_explanation[lang]}")
            summary_parts.append("\n".join(missed_lines))

        return OutgoingReply(
            text="\n\n".join(summary_parts),
            buttons=[[InlineButton(text=self._kb.t("menu_train", lang), callback_data="sim_list")]],
            edit_message=edit_message,
        )

    async def _build_signs_page_reply(
        self,
        lang: Language,
        page: int,
        edit_message: bool,
    ) -> OutgoingReply:
        signs = await self._service.list_signs(lang)
        total_pages = max(1, (len(signs) + _SIGNS_PER_PAGE - 1) // _SIGNS_PER_PAGE)
        current_page = max(0, min(page, total_pages - 1))
        start = current_page * _SIGNS_PER_PAGE
        page_signs = signs[start : start + _SIGNS_PER_PAGE]

        entries = [
            f"{start + i + 1}. {sign.name[lang]}\n{sign.short_explanation[lang]}"
            for i, sign in enumerate(page_signs)
        ]
        text = f"{self._kb.t('signs_list_header', lang)}\n\n" + "\n\n".join(entries)

        nav_row: list[InlineButton] = []
        if current_page > 0:
            nav_row.append(InlineButton(text="⬅️", callback_data=f"signs_list:{current_page - 1}"))
        if current_page < total_pages - 1:
            nav_row.append(InlineButton(text="➡️", callback_data=f"signs_list:{current_page + 1}"))
        buttons = [nav_row] if nav_row else []
        return OutgoingReply(text=text, buttons=buttons, edit_message=edit_message)

    def _build_settings_reply(self, user: UserPreferences, edit_message: bool) -> OutgoingReply:
        lang = user.lang
        pause_key = "btn_resume" if user.paused else "btn_pause"
        rem_key = "btn_reminders_off" if user.reminders_enabled else "btn_reminders_on"
        buttons = [
            [InlineButton(text=self._kb.t(pause_key, lang), callback_data="settings:pause")],
            [InlineButton(text=self._kb.t(rem_key, lang), callback_data="settings:reminders")],
            [InlineButton(text=self._kb.t("btn_lang", lang), callback_data="settings:lang")],
            [
                InlineButton(text=self._kb.t("btn_my_data", lang), callback_data="settings:mydata"),
                InlineButton(
                    text=self._kb.t("btn_delete_data", lang),
                    callback_data="settings:delete",
                ),
            ],
            [InlineButton(text=self._kb.t("btn_back", lang), callback_data="settings:back")],
        ]
        return OutgoingReply(
            text=self._kb.t("settings_title", lang),
            buttons=buttons,
            edit_message=edit_message,
        )
