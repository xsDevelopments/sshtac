"""Results-buffer mark arithmetic. Pure functions, no tmux calls.

tmux numbers pane lines relative to the visible screen: 0 is the top visible
line, negative numbers reach back into history, down to -history_size. We store
a mark as an *absolute* line (history_size + cursor_y at the time) so it stays
put while new output scrolls the screen.

Two things can invalidate a mark, and both are clamped rather than raised:

* history was cleared (`clear-history`, ESC[3J): history_size shrinks below the
  value recorded with the mark, so we capture everything that is left. `clear`
  does this too. If history was empty, or has grown back since, the size doesn't
  show it: then the mark is below the cursor, or no longer on the prompt it was
  set on (`Mark.text`);
* history hit `history-limit`: old lines fall off the top but history_size stops
  growing, so the mark drifts down and a capture may miss earliest lines. We
  flag this so the user knows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Mark:
    line: int  # absolute: history_size + cursor_y when the mark was set
    history_size: int
    text: str = ""  # the prompt on that line, if it looked like one
    width: int = 0  # the pane's width: resizing re-wraps lines, so `text` can't be checked


@dataclass(frozen=True)
class PaneState:
    history_size: int
    cursor_y: int
    history_limit: int
    width: int = 0


@dataclass(frozen=True)
class CaptureRange:
    start: int  # tmux-relative line, for capture-pane -S
    end: int  # tmux-relative line, for capture-pane -E
    note: str | None = None


# Ends like a shell prompt. Not "50%": a progress bar rewrites its line.
PROMPT = re.compile(r"([$#>❯➜]|(?<![0-9 ])%)$")


def mark_at(state: PaneState, line_text: str = "") -> Mark:
    text = line_text.rstrip()
    return Mark(line=state.history_size + state.cursor_y, history_size=state.history_size,
                text=text if PROMPT.search(text) else "", width=state.width)


def marked_line(mark: Mark | None, state: PaneState) -> int | None:
    """The tmux-relative line to read and pass to capture_range as `line_text`,
    or None if there is nothing to compare."""
    if mark is None or not mark.text or mark.width != state.width or state.history_size < mark.history_size \
            or state.history_size >= state.history_limit > 0:
        return None
    line = mark.line - state.history_size
    return line if -state.history_size <= line <= state.cursor_y else None


def capture_range(mark: Mark | None, state: PaneState, line_text: str | None = None) -> CaptureRange:
    """Range from the mark (inclusive) to the cursor line (inclusive). `line_text`
    is what the marked line says now."""
    top = -state.history_size
    end = max(state.cursor_y, 0)
    notes: list[str] = []

    if mark is None:
        start = top
        notes.append("no mark yet; capturing all history")
    elif state.history_size < mark.history_size:
        start = top
        notes.append("history was cleared since the mark; capturing what remains")
    elif line_text is not None and mark.text and not line_text.startswith(mark.text):
        start = top
        notes.append("the screen was cleared since the mark; capturing what remains")
    else:
        start = mark.line - state.history_size
        if start < top:
            start = top
            notes.append("mark is beyond the start of history; clamped")
        if start > end:
            # New output began at the top of the screen as it was at the mark.
            start = min(max(mark.history_size - state.history_size, top), end)
            notes.append("the screen was cleared since the mark; capturing what came after")

    if state.history_limit > 0 and state.history_size >= state.history_limit:
        notes.append("history-limit reached; the earliest lines since the mark may be missing")

    return CaptureRange(start=start, end=end, note="; ".join(notes) or None)
