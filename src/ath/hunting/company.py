"""The self-declared company string of an image, read one way everywhere.

Why one function
----------------
Sysmon 1 records the version-info ``Company`` of an image (the loaders put it in
``signer``). Several layers ask "does this image declare a company?": ATH-013 grades on
it, guard v2 treats its absence as a risk fact, the analyst-seed enrichment copies it and
the seed veto reads it. Each used to test the raw value for truthiness, so a placeholder
counted as a company: Sysmon writes ``-`` for an image with no version info, some
exports write ``?``, and a frame read back through pandas turns a missing cell into the
strings ``nan``, ``None`` or ``<NA>``. An implant with no version information then
"declared" the company ``-`` and was treated like signed per-user software.

What counts as no company
-------------------------
After stripping whitespace: the empty string, ``-``, ``?``, ``nan``, ``none`` and
``<na>`` (case-insensitive), and any missing value. Everything else is returned
stripped, with its case kept -- it is still self-declared and unverified, and this
function says nothing about whether it is true.
"""

from __future__ import annotations

from typing import Any

import pandas as pd

NO_COMPANY_PLACEHOLDERS: frozenset[str] = frozenset({"", "-", "?", "nan", "none", "<na>"})


def normalise_company(value: Any) -> str:
    """The declared company, stripped, or ``""`` when the record declares none."""
    if value is None:
        return ""
    if not isinstance(value, str):
        try:
            if pd.isna(value):
                return ""
        except (TypeError, ValueError):
            pass
    text = str(value).strip()
    return "" if text.casefold() in NO_COMPANY_PLACEHOLDERS else text
