"""Compare only comparable evidence from two executions of the same service."""

from dataclasses import dataclass

from .storage import Run

ORDER = {"ok": 0, "review": 1, "error": 2}
CHANGE_LABELS = {
    "regression": "Piorou",
    "recovery": "Melhorou",
    "evidence_changed": "Mudou a disponibilidade da evidência",
}


@dataclass(frozen=True)
class Change:
    code: str
    title: str
    kind: str
    previous: str | None
    current: str | None


def compare_runs(previous: Run | None, current: Run) -> list[Change]:
    if previous is None:
        return []
    before_by_code = {check.code: check for check in previous.checks}
    after_by_code = {check.code: check for check in current.checks}
    changes = []
    for code in dict.fromkeys([*after_by_code, *before_by_code]):
        before = before_by_code.get(code)
        after = after_by_code.get(code)
        old_status = before.status if before else None
        new_status = after.status if after else None
        if old_status == new_status:
            continue
        kind = "evidence_changed"
        if old_status in ORDER and new_status in ORDER:
            kind = "regression" if ORDER[new_status] > ORDER[old_status] else "recovery"
        changes.append(Change(code, (after or before).title, kind, old_status, new_status))
    return changes
