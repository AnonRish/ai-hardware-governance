"""z3shim: expose libz3's own SMT-LIB2 command interpreter as a ``z3 -smt2 -in`` executable.

Why this exists: the ``z3-solver`` wheel ships ``libz3`` and the Python API but no command-line
binary, while ``yosys-smtbmc`` (used by SymbiYosys) talks to solvers over stdin/stdout. This adapter
reads SMT-LIB2 text incrementally, splits it into complete top-level commands, and evaluates each one
with ``Z3_eval_smtlib2_string`` on a single persistent context, so ``push``/``pop``, ``check-sat`` and
``get-value`` behave exactly as in the native binary. No solving logic is implemented here; all
decisions are made by libz3.
"""

from __future__ import annotations

import sys
from collections.abc import Iterator
from typing import TextIO

import z3


class SexprSplitter:
    """Incrementally split SMT-LIB2 text into complete top-level commands.

    Handles string literals (with the ``""`` escape), quoted symbols ``|...|`` and ``;`` comments.
    """

    def __init__(self) -> None:
        self._buf: list[str] = []
        self._depth = 0
        self._in_string = False
        self._in_quoted = False
        self._in_comment = False

    def _consume_literal(self, ch: str) -> bool:
        """Advance comment / string / quoted-symbol states; True if ``ch`` belonged to one of them."""
        if self._in_comment:
            self._in_comment = ch != "\n"
            return True
        if self._in_string or self._in_quoted:
            self._buf.append(ch)
            if self._in_string and ch == '"':
                self._in_string = False
            elif self._in_quoted and ch == "|":
                self._in_quoted = False
            return True
        return False

    def _structural(self, ch: str) -> str | None:
        """Track nesting; return the finished command when the outermost ``)`` closes."""
        if ch == '"':
            self._in_string = True
        elif ch == "|":
            self._in_quoted = True
        elif ch == "(":
            self._depth += 1
        elif ch == ")":
            self._depth -= 1
            if self._depth == 0:
                command = "".join(self._buf)
                self._buf.clear()
                return command
        return None

    def feed(self, text: str) -> Iterator[str]:
        for ch in text:
            if self._consume_literal(ch):
                continue
            if ch == ";":
                self._in_comment = True
                continue
            if self._depth == 0 and ch != "(":
                # Between top-level commands only "(" is meaningful: whitespace, a UTF-8 BOM, stray
                # bytes or an unmatched ")" are skipped instead of being glued onto the next command.
                continue
            self._buf.append(ch)
            command = self._structural(ch)
            if command is not None:
                yield command


def _evaluate(ctx: z3.Context, command: str) -> str:
    try:
        return str(z3.Z3_eval_smtlib2_string(ctx.ref(), command))
    except z3.Z3Exception as exc:  # libz3 reports malformed input through exceptions
        message = str(exc).replace('"', "'")
        return f'(error "{message}")\n'


def serve(stdin: TextIO, stdout: TextIO) -> int:
    ctx = z3.Context()
    splitter = SexprSplitter()
    for line in iter(stdin.readline, ""):
        for command in splitter.feed(line):
            if command.replace(" ", "") == "(exit)":
                return 0
            result = _evaluate(ctx, command)
            if result:
                stdout.write(result if result.endswith("\n") else result + "\n")
                stdout.flush()
    return 0


def main() -> None:
    args = sys.argv[1:]
    if any(a in ("-version", "--version") for a in args):
        sys.stdout.write(f"Z3 version {z3.get_version_string()} (libz3 via z3shim)\n")
        raise SystemExit(0)
    if "-in" not in args:
        sys.stderr.write("z3shim: only interactive SMT-LIB2 mode is supported (z3 -smt2 -in)\n")
        raise SystemExit(2)
    raise SystemExit(serve(sys.stdin, sys.stdout))


if __name__ == "__main__":
    main()
