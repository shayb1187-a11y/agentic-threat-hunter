"""Where on disk an executable image lives, as one of four coarse classes.

Why this exists
---------------
The holdout-v1 forensic replay (``docs/holdout-v1-windows-results.md``) found the model
judging processes by name and by Sysmon's ``Company`` string, never by *where the image
ran from*. A ``cmd.exe`` in ``C:\\Windows\\System32`` and a ``svcmon.exe`` in a user's
``AppData`` are different claims about how a program arrived on the host, and the path
is recorded on every process-creation row.

One classifier, re-exported
---------------------------
This module used to carry its own copy of the classifier, and the two copies disagreed:
``\\??\\C:\\Windows\\system32\\conhost.exe`` was ``system`` to the rules and ``other``
to the model, and ``C:\\x\\Windows\\y.exe`` the other way round. The model and ATH-013
must never describe one image two ways, so the definition now lives once in
:mod:`ath.hunting.path_class` and is re-exported here under the names agent code
imports. :func:`path_class` keeps this layer's contract: a missing path has **no**
class and returns ``""``, so callers say "not recorded" instead of inventing ``other``.
"""

from __future__ import annotations

from ath.hunting.path_class import (
    OTHER,
    PATH_CLASSES,
    PROGRAM_FILES,
    SYSTEM,
    USER_WRITABLE,
    path_class,
)

__all__ = ["OTHER", "PATH_CLASSES", "PROGRAM_FILES", "SYSTEM", "USER_WRITABLE", "path_class"]
