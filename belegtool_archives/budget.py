# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Shared bomb budget of one container import (pure bookkeeping, no I/O).

One :class:`_Budget` is created per top-level import (``archives._new_budget``, which
reads the monkeypatchable caps at call time) and threaded unchanged into every nested
container. It only counts; the callers in ``archives.py`` decide what to charge.

Counters
--------
``bytes``    retained/decoded bytes, 0 <= bytes <= max_bytes (refundable)
``work``     inflated/read bytes, limit ``max_work`` (never refunded)
``members``  materialized members/nodes, limit ``max_members`` (never refunded)
``parse_cost`` model cost of the structured mail-header parses of the WHOLE import (every mail, nested ones
             included), limit ``max_parse_cost`` (never refunded, monotone). It also pays for the blank lines of a
             delivery-status part (``_EML_DSN_BLANK_COST`` per line)
``lines``    lines handed to the stdlib MIME parser by the WHOLE import, limit ``max_lines`` (never refunded,
             monotone): every parse of a mail charges its line count (top level, nested message/rfc822 re-parses,
             .eml in zip/tar/msg, boundary-recovery re-parses), so a chain of nested mails or a zip of many big mails
             cannot re-parse the same 12 M lines again and again (the per-mail cap ``_EML_MAX_LINES`` stays)
``tar_header_bytes`` header data of TAR members beyond their 512-byte blocks (PAX, GNU long names, sparse maps) of
             the WHOLE import, limit ``archives._TAR_MAX_EXT_HEADER_TOTAL`` (never refunded; counted by ``tar_guard``)
``tar_records`` PAX records and sparse segments kept on TAR members, WHOLE import, limit
             ``archives._TAR_MAX_RECORDS_TOTAL`` (never refunded)
``msg_meter``  modelled CPU time (about 1 us per unit) of the ``.msg`` path for the WHOLE import
             (:class:`CostMeter`, limit ``max_msg_cost`` plus ``credit_input`` for the size of the top-level input,
             never refunded), charged by ``msg_reader`` for what can multiply a small input: directory entries, decoded
             compressed RTF and checksums that fail. Plain reads are linear in the input and are not charged

CHARGING RULES (as implemented in ``archives.py``)
--------------------------------------------------
=====================================  ==========================  ==========================  ==================
What                                    bytes                       work                        refundable
=====================================  ==========================  ==========================  ==================
ZIP member, before reading              reserve = min(file_size,    -                           settled below
                                        read_room)
ZIP member, reading                     -                           got (every chunk read,      no
                                                                    also on failed reads)
ZIP member, success                     settle: got - reserve       (already charged)           container member:
                                        (net: got)                                              charge ``got`` back
                                                                                                if it opened as a
                                                                                                real container
ZIP member, BadZipFile (CRC)            reservation is kept         got                         no
ZIP member, other read error            got (reservation settled    got                         no
                                        to what was inflated)
ZIP member, over the cap                work-bound: reservation     got                         no
                                        returned (0 net);
                                        byte-bound: filled to
                                        the cap (remaining)
TAR gz/bz2/xz stream, success           len(inflated tar), once     len(inflated tar) +         no (members are
                                                                    1024 per stream             slices of it: the
                                                                                                "stream credit")
TAR stream, corrupt                     min(len(out)+partial,       same + 1024 per stream      no
                                        read_room)
TAR stream, truncated                   len(out)                    len(out)                    no
TAR stream, over the cap                nothing (byte budget        len(out) (+ 1024)           no
                                        must not fill)
TAR stream, too many streams            len(out)                    1024 per ACCEPTED stream    no
                                                                    (the refused one pays
                                                                    nothing; the cost is
                                                                    clamped to work_remaining)
TAR member, failed read                 nothing                     read so far (the stream     no
                                                                    credit it covers is spent)
TAR member (plain tar)                  len(content)                len(content)                container member:
                                                                                                its own charge
TAR member (compressed tar)             len(content) minus the      same as bytes               container member:
                                        stream credit still                                     only that excess
                                        unused (credit is
                                        consumed member by member)
TAR member, over the cap                fills the byte budget       len(content) - credit       no
                                        (byte-bound) or nothing
                                        (work-bound)
Converted member (``_convert``)         delta = max(0, len(out)     min(delta, bytes_remaining, no
                                        - len(input)) when it fits  work_remaining) even when
                                                                    the output is dropped
Converted member, output too large      nothing                     min(delta, bytes_remaining, no
                                                                    work_remaining)
Nestable container member (all paths)   charged BEFORE the nested   charged with the read       ``refund(charged)``
                                        extract                                                 only if it opened as
                                                                                                a real container;
                                                                                                a stub keeps it
Mail body (EML / MSG)                   len(body) when it fits      MSG: len(body) (+ RTF       no
                                        (``would_exceed`` false)    size, + decoded RTF
                                                                    overflow); EML: nothing
MSG body over the read cap              nothing                     min(room, work_remaining)   no
Mail attachment (EML / MSG data)        len(data), only if          len(data)                   as nestable member
                                        ``fits`` (bytes AND work)
Member / stub node                      -                           -                           ``members`` +1 per
                                                                                                node; never refunded
Structured mail header fetch            -                           -                           ``parse_cost`` += the
(``_GuardedHeaderRegistry``, every                                                              model cost of the
mail of the import, nested too)                                                                 fetch (``archives.
                                                                                                _header_cost``) BEFORE
                                                                                                it is parsed; never
                                                                                                refunded, also not for
                                                                                                a refused fetch or a
                                                                                                mail that degrades to a
                                                                                                stub
Mail parse (every ``BytesFeedParser``    -                           -                           ``lines`` += the line
run: top level, nested rfc822/.eml,                                                                  count of the parsed
recovery re-parse)                                                                                   bytes, BEFORE the
                                                                                                     parse; never
                                                                                                     refunded
=====================================  ==========================  ==========================  ==================

INVARIANTS
----------
* 0 <= ``bytes`` <= ``max_bytes`` in normal operation: ``take_bytes`` clamps at 0 from
  below, and callers reserve/charge only within ``read_room`` or after ``fits`` /
  ``would_exceed``.
* ``work`` is monotone non-decreasing (``take_work`` ignores negative values).
* A refund never exceeds the charge it reverses (``refund`` is given the member's own
  charge and clamps at 0), and only a member that opened as a real container is refunded.
* ``parse_cost`` is monotone non-decreasing (``take_parse_cost`` ignores negative values); a nested mail can
  neither reset nor refund it, so N nested mails cost N mails' worth against ONE budget.
* ``lines`` is monotone non-decreasing (``take_lines`` ignores negative values).
* The shared ``parse_cost`` protects at most ~30 s of MODEL cost (``_EML_COST_BUDGET``) per import. Order matters: an
  early crafted mail can exhaust the shared budget, and every later mail of the import then degrades to a stub (known
  and accepted: the import stays bounded, a good mail after a bad one is lost, not the other way round). The
  headroom of legit imports (< 1.5 M for 500 members) is ~20x only WITH the 500-member cap; without it a legit mix
  costs 11.35 M, i.e. ~2.6x.
* ``read_room`` = min(bytes_remaining, work_remaining) caps every single read.
* The multi-stream tar loop re-evaluates its room per stream (what it inflated is charged only at the end, so it counts as
  spoken for): ``work`` never ends above ``max_work`` through it; the work-limit error is raised before it would.
"""

from typing import Callable, Optional, Union
import io

#: Host-supplied converter ``convert_member(content, name) -> PDF bytes | io.BytesIO``.
#: It receives a member's raw bytes and file name and returns the PDF (bytes or ``io.BytesIO``); it must raise on
#: failure, which degrades only that member to "nicht importierbar". Its output beyond the input size is charged
#: to the budget (see the table above).
ConvertMember = Callable[[bytes, str], Union[bytes, io.BytesIO]]


def _fmt_size(n: int) -> str:
    """Human unit for limit messages (small test/host caps must not read "0 MB")."""
    if n >= 1024 * 1024:
        return f"{n // (1024 * 1024)} MB"
    if n >= 1024:
        return f"{n // 1024} KB"
    return f"{n} Bytes"


class CostMeter:
    """One monotone budget of modelled CPU time. :meth:`charge` is asked BEFORE (or, for decoder output, right after a
    bounded) piece of work; once it refuses, the meter is exhausted and refuses everything further. Optional work with
    a fallback (decoding an RTF) asks :attr:`decode_room` first and leaves a quarter of the budget to the directories."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.spent = 0
        self.exhausted = False

    def charge(self, units: int) -> bool:
        if self.exhausted or units > self.limit - self.spent:
            self.spent, self.exhausted = self.limit, True
            return False
        self.spent += max(0, units)
        return True

    def grant(self, units: int) -> None:
        self.limit += max(0, units)

    @property
    def decode_room(self) -> int:
        return 0 if self.exhausted else max(0, self.limit - self.limit // 4 - self.spent)


class _Budget:
    """Bomb budget shared across every nesting level of one import.

    Tracks actually-decoded bytes and the number of materialized members so that
    nested containers add to the SAME running totals instead of each getting a
    fresh cap (which would let a tree of small archives compound far past the
    intended limit). Constructed once at the top level by ``archives._new_budget``
    from the current module constants (so the bomb-guard tests' monkeypatching still
    applies) and threaded unchanged into every recursive call.
    """

    def __init__(self, max_bytes: int, max_members: int, max_depth: int,
                 convert_member: Optional[ConvertMember] = None, *, max_work: int, max_parse_cost: int = 0,
                 max_lines: int = 1 << 62, max_msg_cost: int = 1 << 62):
        self.convert_member = convert_member
        self.max_bytes = max_bytes
        self.max_members = max_members
        self.max_depth = max_depth
        self.bytes = 0
        self.members = 0
        self.max_work = max_work  # caller passes _ARCHIVE_WORK_FACTOR * max_bytes, read at call time
        self.work = 0  # total inflated/read bytes, never refunded
        self.max_parse_cost = max_parse_cost  # caller passes archives._EML_COST_BUDGET, read at call time
        self.parse_cost = 0  # summed model cost (us) of all structured mail-header parses of the import, never refunded
        self.max_lines = max_lines  # caller passes archives._EML_MAX_LINES_TOTAL, read at call time
        self.lines = 0  # lines of all mail parses of the import, never refunded
        self.tar_header_bytes = 0  # TAR header data of all tars of the import, never refunded
        self.tar_records = 0  # PAX records + sparse segments of all TAR members of the import, never refunded
        self.msg_meter = CostMeter(max_msg_cost)  # caller passes archives._MSG_COST_BUDGET, read at call time

    @property
    def bytes_remaining(self) -> int:
        return self.max_bytes - self.bytes

    @property
    def work_remaining(self) -> int:
        return self.max_work - self.work

    @property
    def read_room(self) -> int:
        """Cap for ONE read: the smaller of the byte budget and the work budget."""
        return min(self.bytes_remaining, self.work_remaining)

    @property
    def work_bound(self) -> bool:
        """True when the work limit (not the byte budget) is the binding one."""
        return self.work_remaining < self.bytes_remaining

    def credit_input(self, units: int) -> None:
        """Grow the .msg cost budget by what the top-level input justifies (called once, after reading it)."""
        self.msg_meter.grant(units)

    def take_work(self, n: int) -> None:
        self.work += max(0, n)

    @property
    def parse_room(self) -> int:
        return max(0, self.max_parse_cost - self.parse_cost)

    def take_parse_cost(self, n: int) -> None:
        self.parse_cost += max(0, n)

    def take_lines(self, n: int) -> None:
        self.lines += max(0, n)

    @property
    def lines_exhausted(self) -> bool:
        return self.lines > self.max_lines

    def fits(self, n: int) -> bool:
        return not self.would_exceed(n) and self.work + n <= self.max_work

    def can_take_member(self) -> bool:
        return self.members < self.max_members

    def take_member(self) -> None:
        self.members += 1

    def would_exceed(self, n: int) -> bool:
        return self.bytes + n > self.max_bytes

    def take_bytes(self, n: int) -> None:
        # Negative n refunds (a failed read settles to what was really inflated).
        self.bytes = max(0, self.bytes + n)

    def refund(self, charged: int) -> None:
        """Give back what ONE member was charged (never more than that, never below 0)."""
        self.bytes = max(0, self.bytes - max(0, charged))
