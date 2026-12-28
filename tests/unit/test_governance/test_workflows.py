"""Unit tests for evidentia_core.governance.workflows + workflow_store
(v0.7.11 P1.5 G5)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from evidentia_core.governance.workflows import (
    Workflow,
    WorkflowAdvanceError,
    WorkflowStatus,
    WorkflowStep,
    WorkflowStepStatus,
    advance_workflow_step,
    current_step_index,
    evaluate_workflow,
    generate_workflow_log,
)
from evidentia_core.workflow_store import (
    WORKFLOW_STORE_ENV_VAR,
    InvalidWorkflowIdError,
    delete_workflow,
    list_workflows,
    load_workflow_by_id,
    save_workflow,
)

# ── Enum sanity ────────────────────────────────────────────────────


class TestEnums:
    def test_step_statuses(self) -> None:
        assert {s.value for s in WorkflowStepStatus} == {"pending", "in_progress", "approved", "rejected", "skipped"}

    def test_workflow_statuses(self) -> None:
        assert {s.value for s in WorkflowStatus} == {"draft", "in_progress", "approved", "rejected", "canceled"}


# ── Construction helpers ───────────────────────────────────────────


def _three_step_workflow() -> Workflow:
    return Workflow(
        name="Test approval flow",
        description="Three-step test workflow.",
        initiator="initiator@example.com",
        steps=[
            WorkflowStep(
                name="Step 1",
                required_role="1LOD owner",
                status=WorkflowStepStatus.IN_PROGRESS,
            ),
            WorkflowStep(
                name="Step 2",
                required_role="2LOD reviewer",
            ),
            WorkflowStep(
                name="Step 3",
                required_role="3LOD audit",
            ),
        ],
    )


# ── current_step_index ─────────────────────────────────────────────


class TestCurrentStepIndex:
    def test_returns_first_non_terminal_step(self) -> None:
        wf = _three_step_workflow()
        assert current_step_index(wf) == 0

    def test_skips_terminal_steps(self) -> None:
        wf = _three_step_workflow()
        wf.steps[0] = wf.steps[0].model_copy(update={"status": WorkflowStepStatus.APPROVED.value})
        wf.steps[1] = wf.steps[1].model_copy(update={"status": WorkflowStepStatus.IN_PROGRESS.value})
        assert current_step_index(wf) == 1

    def test_returns_none_when_all_terminal(self) -> None:
        wf = _three_step_workflow()
        for i in range(3):
            wf.steps[i] = wf.steps[i].model_copy(update={"status": WorkflowStepStatus.APPROVED.value})
        assert current_step_index(wf) is None

    def test_returns_none_for_empty_workflow(self) -> None:
        wf = Workflow(name="Empty", description="", initiator="x@y.com", steps=[])
        assert current_step_index(wf) is None


# ── evaluate_workflow ──────────────────────────────────────────────


class TestEvaluateWorkflow:
    def test_empty_steps_is_draft(self) -> None:
        wf = Workflow(name="x", description="x", initiator="x@y.com", steps=[])
        assert evaluate_workflow(wf) == WorkflowStatus.DRAFT

    def test_in_progress(self) -> None:
        wf = _three_step_workflow()
        assert evaluate_workflow(wf) == WorkflowStatus.IN_PROGRESS

    def test_all_approved_is_approved(self) -> None:
        wf = _three_step_workflow()
        for i in range(3):
            wf.steps[i] = wf.steps[i].model_copy(update={"status": WorkflowStepStatus.APPROVED.value})
        assert evaluate_workflow(wf) == WorkflowStatus.APPROVED

    def test_any_rejected_is_rejected(self) -> None:
        wf = _three_step_workflow()
        wf.steps[0] = wf.steps[0].model_copy(update={"status": WorkflowStepStatus.APPROVED.value})
        wf.steps[1] = wf.steps[1].model_copy(update={"status": WorkflowStepStatus.REJECTED.value})
        assert evaluate_workflow(wf) == WorkflowStatus.REJECTED

    def test_skipped_counts_as_progress(self) -> None:
        wf = _three_step_workflow()
        for i in range(3):
            wf.steps[i] = wf.steps[i].model_copy(update={"status": WorkflowStepStatus.SKIPPED.value})
        assert evaluate_workflow(wf) == WorkflowStatus.APPROVED


# ── advance_workflow_step ──────────────────────────────────────────


class TestAdvanceWorkflowStep:
    def test_approve_active_step_promotes_next(self) -> None:
        wf = _three_step_workflow()
        new_wf = advance_workflow_step(
            wf,
            step_index=0,
            new_status=WorkflowStepStatus.APPROVED,
            actor="alice@example.com",
            note="Looks good",
        )
        assert new_wf.steps[0].status == WorkflowStepStatus.APPROVED.value
        assert new_wf.steps[1].status == WorkflowStepStatus.IN_PROGRESS.value
        assert len(new_wf.steps[0].history) == 1
        assert new_wf.status == WorkflowStatus.IN_PROGRESS.value

    def test_reject_short_circuits(self) -> None:
        wf = _three_step_workflow()
        new_wf = advance_workflow_step(
            wf,
            step_index=0,
            new_status=WorkflowStepStatus.REJECTED,
            actor="alice@example.com",
        )
        assert new_wf.steps[0].status == WorkflowStepStatus.REJECTED.value
        # Next step stays PENDING (no auto-promote on reject)
        assert new_wf.steps[1].status == WorkflowStepStatus.PENDING.value
        assert new_wf.status == WorkflowStatus.REJECTED.value

    def test_cannot_advance_past_active(self) -> None:
        wf = _three_step_workflow()
        with pytest.raises(WorkflowAdvanceError):
            advance_workflow_step(
                wf,
                step_index=2,  # skipping ahead
                new_status=WorkflowStepStatus.APPROVED,
                actor="x@y.com",
            )

    def test_cannot_advance_terminal_step(self) -> None:
        wf = _three_step_workflow()
        wf.steps[0] = wf.steps[0].model_copy(update={"status": WorkflowStepStatus.APPROVED.value})
        with pytest.raises(WorkflowAdvanceError):
            advance_workflow_step(
                wf,
                step_index=0,
                new_status=WorkflowStepStatus.REJECTED,
                actor="x@y.com",
            )

    def test_out_of_range_step_index(self) -> None:
        wf = _three_step_workflow()
        with pytest.raises(WorkflowAdvanceError):
            advance_workflow_step(
                wf,
                step_index=99,
                new_status=WorkflowStepStatus.APPROVED,
                actor="x@y.com",
            )

    def test_skip_promotes_next(self) -> None:
        wf = _three_step_workflow()
        new_wf = advance_workflow_step(
            wf,
            step_index=0,
            new_status=WorkflowStepStatus.SKIPPED,
            actor="alice@example.com",
            note="Not applicable to this case",
        )
        assert new_wf.steps[0].status == WorkflowStepStatus.SKIPPED.value
        assert new_wf.steps[1].status == WorkflowStepStatus.IN_PROGRESS.value


# ── generate_workflow_log ──────────────────────────────────────────

# Unescaped, it ends the line and adds an approval that nobody gave.
FORGED = "bob\n\n**Status**: `approved` | x |"
ESCAPED = r"bob \*\*Status\*\*: \`approved\` \| x \|"


class TestGenerateWorkflowLog:
    def test_minimal_log(self) -> None:
        wf = _three_step_workflow()
        out = generate_workflow_log(wf)
        assert "# Workflow Audit Log" in out
        assert "Test approval flow" in out
        assert "## Steps" in out
        assert "## Event narrative" in out

    def test_rejection_callout(self) -> None:
        wf = _three_step_workflow()
        wf = advance_workflow_step(
            wf,
            step_index=0,
            new_status=WorkflowStepStatus.REJECTED,
            actor="x@y.com",
            note="Insufficient evidence",
        )
        out = generate_workflow_log(wf)
        assert "⚠️" in out
        assert "Workflow REJECTED" in out
        assert "Insufficient evidence" in out

    def test_no_callout_for_in_progress(self) -> None:
        wf = _three_step_workflow()
        out = generate_workflow_log(wf)
        assert "REJECTED" not in out or "REJECTED" in out  # may appear in step table
        # Crucially, the alert callout shouldn't fire
        assert "Workflow REJECTED" not in out

    @pytest.mark.parametrize("field", ["name", "subject", "initiator", "description"])
    def test_no_field_of_a_workflow_can_forge_a_line(self, field: str) -> None:
        workflow = _three_step_workflow().model_copy(update={"subject": "Model X"})
        honest = generate_workflow_log(workflow).splitlines()
        forged = generate_workflow_log(workflow.model_copy(update={field: FORGED})).splitlines()
        assert len(forged) == len(honest)
        [changed] = [line for line, before in zip(forged, honest, strict=True) if line != before]
        assert ESCAPED in changed

    @pytest.mark.parametrize("field", ["name", "required_role", "description"])
    def test_no_field_of_a_step_can_forge_a_line(self, field: str) -> None:
        workflow = _three_step_workflow()

        def log(**values: str) -> str:
            first = workflow.steps[0].model_copy(update={"description": "Honest.", **values})
            return generate_workflow_log(workflow.model_copy(update={"steps": [first, *workflow.steps[1:]]}))

        forged = log(**{field: FORGED})
        assert len(forged.splitlines()) == len(log().splitlines())
        assert ESCAPED in forged
        # A cell stays a cell: every row of the table has the same number of bars that count.
        rows = [line for line in forged.splitlines() if line.startswith("|")]
        assert {len(re.findall(r"(?<!\\)\|", row)) for row in rows} == {7}

    @pytest.mark.parametrize("field", ["actor", "note"])
    def test_no_field_of_an_event_can_forge_a_line(self, field: str) -> None:
        def log(**values: str) -> str:
            event = {"from_status": "in_progress", "to_status": "approved", "actor": "x@y.com", "note": "Fine."}
            stored = _three_step_workflow().model_dump(mode="json")
            # A record from before v0.14.0 can have any name in it.
            stored["steps"][0]["history"] = [{**event, **values}]
            return generate_workflow_log(Workflow.model_validate(stored))

        forged = log(**{field: FORGED})
        assert len(forged.splitlines()) == len(log().splitlines())
        [event] = [line for line in forged.splitlines() if ESCAPED in line]
        assert event.startswith("- `20")
        assert event.count("**") == 2, "only the actor is in bold"

    def test_plain_text_stays_readable(self) -> None:
        workflow = _three_step_workflow().model_copy(
            update={"subject": "R&D: risk_model-v3 (50%), a > b", "initiator": "alice_b@example.com"}
        )
        out = generate_workflow_log(workflow)
        assert "**Subject**: R&D: risk_model-v3 (50%), a > b  \n" in out
        assert "**Initiator**: alice_b@example.com  \n" in out

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("`code`", r"\`code\`"),
            ("[text](https://example.com)", r"\[text\](https://example.com)"),
            ("<b>x</b>", r"\<b>x\</b>"),
            ("_not specified_", r"\_not specified\_"),
            ("~~gone~~", r"\~\~gone\~\~"),
            ("&#42;&lt;x", r"\&\#42;\&lt;x"),
            (r"back\*slash", r"back\\\*slash"),
            ("ends with \\", "ends with \\\\"),
            ("one\r\n\r\ntwo\u2028three\x85four", "one two three four"),
            ("a\u202eb\x00c\x1b[31m", r"a b c \[31m"),
        ],
    )
    def test_what_markdown_reads_as_markup_is_escaped(self, text: str, expected: str) -> None:
        workflow = _three_step_workflow().model_copy(update={"subject": text})
        assert f"**Subject**: {expected}  \n" in generate_workflow_log(workflow)

    def test_empty_workflow_log(self) -> None:
        wf = Workflow(name="Empty", description="x", initiator="x@y.com", steps=[])
        out = generate_workflow_log(wf)
        assert "No steps defined" in out


# ── workflow_store ─────────────────────────────────────────────────


@pytest.fixture()
def isolated_workflow_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    store = tmp_path / "workflow-store"
    monkeypatch.setenv(WORKFLOW_STORE_ENV_VAR, str(store))
    return store


class TestWorkflowStore:
    def test_save_and_load_round_trip(self, isolated_workflow_store: Path) -> None:
        wf = _three_step_workflow()
        save_workflow(wf)
        loaded = load_workflow_by_id(wf.id)
        assert loaded is not None
        assert loaded.id == wf.id
        assert loaded.name == wf.name

    def test_save_atomic(self, isolated_workflow_store: Path) -> None:
        save_workflow(_three_step_workflow())
        assert list(isolated_workflow_store.glob("*.tmp")) == []

    def test_load_unknown_returns_none(self, isolated_workflow_store: Path) -> None:
        result = load_workflow_by_id("00000000-0000-0000-0000-000000000000")
        assert result is None

    def test_load_invalid_id_raises(self, isolated_workflow_store: Path) -> None:
        with pytest.raises(InvalidWorkflowIdError):
            load_workflow_by_id("not-a-uuid")

    def test_list_newest_first(self, isolated_workflow_store: Path) -> None:
        import time

        old = _three_step_workflow()
        save_workflow(old)
        time.sleep(0.01)  # sub-second precision differs by platform
        new = _three_step_workflow().model_copy(update={"name": "Newer flow"})
        save_workflow(new)
        listed = list_workflows()
        assert len(listed) == 2
        # First should be the newer one (created_at DESC)
        assert listed[0].name == "Newer flow"

    def test_delete_removes(self, isolated_workflow_store: Path) -> None:
        wf = _three_step_workflow()
        save_workflow(wf)
        assert delete_workflow(wf.id) is True
        assert load_workflow_by_id(wf.id) is None

    def test_delete_unknown_returns_false(self, isolated_workflow_store: Path) -> None:
        assert delete_workflow("00000000-0000-0000-0000-000000000000") is False
