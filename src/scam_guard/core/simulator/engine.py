from __future__ import annotations

from uuid import uuid4

from scam_guard.adapters.storage.sqlite_repo import (
    SimulationSessionRecord,
    SQLiteRepository,
)
from scam_guard.core.knowledge.loader import KnowledgeBase
from scam_guard.core.schemas import (
    Language,
    ScenarioChoiceView,
    ScenarioDefinition,
    ScenarioOverview,
    ScenarioStepView,
    SimulationProgress,
)


class SimulatorError(ValueError):
    """Raised when a simulation operation references invalid state, scenario, or choice."""


class SimulatorEngine:
    """Stateful engine driving the 6 interactive bilingual educational scenarios."""

    def __init__(self, kb: KnowledgeBase, repo: SQLiteRepository) -> None:
        self._kb = kb
        self._repo = repo

    def list_scenarios(self, lang: Language) -> list[ScenarioOverview]:
        """Return localized overviews for all available scenarios."""
        return [
            ScenarioOverview(
                id=sc.id,
                title=sc.title[lang],
                description=sc.description[lang],
                target_sign_ids=list(sc.target_sign_ids),
                total_steps=len(sc.steps),
            )
            for sc in self._kb.list_scenarios()
        ]

    async def start_session(
        self,
        scenario_id: str,
        lang: Language,
        user_hash: str | None = None,
    ) -> SimulationProgress:
        """Start a new persisted simulation session and return step 0."""
        try:
            scenario = self._kb.get_scenario(scenario_id)
        except KeyError as exc:
            raise SimulatorError(f"Unknown scenario: {scenario_id}") from exc

        session_id = uuid4().hex[:16]
        record = SimulationSessionRecord(
            session_id=session_id,
            user_hash=user_hash,
            scenario_id=scenario_id,
            lang=lang,
            current_step=0,
            score=0,
            missed_sign_ids=[],
            completed=False,
        )
        await self._repo.save_simulation_session(record)
        return SimulationProgress(
            session_id=session_id,
            completed=False,
            current_step=self._build_step_view(scenario, 0, lang),
        )

    async def submit_answer(
        self,
        session_id: str,
        choice_id: str,
        user_hash: str | None = None,
    ) -> SimulationProgress:
        """Apply a user choice to an active simulation session and advance state."""
        record = await self._repo.get_simulation_session(session_id)
        if record is None:
            raise SimulatorError(f"Unknown session: {session_id}")
        if (
            record.user_hash is not None
            and user_hash is not None
            and record.user_hash != user_hash
        ):
            raise SimulatorError(f"Unknown session: {session_id}")
        if record.completed:
            raise SimulatorError(f"Session is already completed: {session_id}")

        try:
            scenario = self._kb.get_scenario(record.scenario_id)
        except KeyError as exc:
            raise SimulatorError(f"Unknown scenario: {record.scenario_id}") from exc

        if record.current_step < 0 or record.current_step >= len(scenario.steps):
            raise SimulatorError(f"Invalid step index {record.current_step} for session {session_id}")

        step = scenario.steps[record.current_step]
        choice = next((c for c in step.choices if c.id == choice_id), None)
        if choice is None:
            raise SimulatorError(f"Unknown choice '{choice_id}' for step {record.current_step}")

        new_score = record.score + (1 if choice.is_safe else 0)
        new_missed = list(record.missed_sign_ids)
        seen = set(new_missed)
        for sign_id in choice.missed_sign_ids:
            if sign_id not in seen:
                seen.add(sign_id)
                new_missed.append(sign_id)

        next_step = record.current_step + 1
        is_completed = next_step >= len(scenario.steps)
        updated = SimulationSessionRecord(
            session_id=record.session_id,
            user_hash=record.user_hash if record.user_hash is not None else user_hash,
            scenario_id=record.scenario_id,
            lang=record.lang,
            current_step=next_step,
            score=new_score,
            missed_sign_ids=new_missed,
            completed=is_completed,
        )
        await self._repo.save_simulation_session(updated)

        feedback = choice.feedback[record.lang]
        if is_completed:
            missed_signs = [self._kb.get_sign(sid) for sid in new_missed]
            return SimulationProgress(
                session_id=session_id,
                completed=True,
                current_step=None,
                last_feedback=feedback,
                score=new_score,
                max_score=len(scenario.steps),
                missed_signs=missed_signs,
            )

        return SimulationProgress(
            session_id=session_id,
            completed=False,
            current_step=self._build_step_view(scenario, next_step, record.lang),
            last_feedback=feedback,
        )

    @staticmethod
    def _build_step_view(
        scenario: ScenarioDefinition,
        step_index: int,
        lang: Language,
    ) -> ScenarioStepView:
        step = scenario.steps[step_index]
        return ScenarioStepView(
            scenario_id=scenario.id,
            step_index=step_index,
            total_steps=len(scenario.steps),
            speaker_message=step.speaker_message[lang],
            choices=[
                ScenarioChoiceView(id=choice.id, label=choice.label[lang])
                for choice in step.choices
            ],
        )
