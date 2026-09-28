"""Where an executable lives, as a small closed vocabulary.

Why a classifier and not a regex per rule
-----------------------------------------
Three layers ask the same question about an image path -- the rare-image rule
(ATH-013), the autorun rule (ATH-015) and the triage veto on analyst seeds -- and the
agent layer shows the same class to the model (:mod:`ath.agent.path_class` re-exports
this module). A question asked in several places with several regexes is answered
several ways; this module answers it once, purely: a string in, one of four class names
out, no telemetry, no environment, no I/O.

The four classes
----------------
``user-writable``
    ``\\AppData\\``, ``\\Temp\\``, ``\\Downloads\\``, ``\\Users\\Public\\``,
    ``\\ProgramData\\``. Directories an unprivileged process can write an executable
    into. Legitimate software lives here too -- per-user installs of OneDrive, Teams,
    Zoom and VS Code do, by design -- so the class is a *precondition* for suspicion,
    never a verdict.
``system``
    ``\\Windows\\`` **at the root of a volume**, and not also user-writable. A folder
    named ``Windows`` anywhere else (``C:\\x\\Windows\\y.exe``) is an ordinary folder.
``program-files``
    ``\\Program Files\\`` and ``\\Program Files (x86)\\`` at the root of a volume:
    writable only by administrators, which is what installers are for.
    ``C:\\Windows\\Program Files\\x.exe`` is therefore ``system``, not program-files.
``other``
    Everything else, including an empty or unparseable path. Deliberately a real class
    rather than an error: a Linux path, a UNC share or a second drive's tool folder is a
    fact about the telemetry, not a failure to classify.

The root, and the prefixes in front of it
-----------------------------------------
The root is what follows the drive letter or an NT prefix. Sources record one file as
``C:\\Windows\\...``, ``\\??\\C:\\Windows\\...``, ``\\\\?\\C:\\Windows\\...`` or
``\\Device\\HarddiskVolume3\\Windows\\...``; the prefix is removed before classifying, so
every spelling gets one class. A relative path (``Windows\\System32\\cmd.exe``) is read
as starting at a root. A volume *shadow copy* (``HarddiskVolumeShadowCopyN``) is not a
volume prefix and is left alone.

Precedence, stated because it decides a real case
-------------------------------------------------
User-writable wins over system: ``C:\\Windows\\Temp\\x.exe`` is ``user-writable``.
That directory is under ``\\Windows\\`` and is still where services, installers and
remote-execution tooling drop binaries (ATH-008 already treats it as a staging path),
so calling it ``system`` would hand a dropped binary the standing of the operating
system. User-writable fragments are matched anywhere in the path, not only at the root:
``D:\\build\\Temp\\x.exe`` is as writable as ``C:\\Temp\\x.exe``.

What this does not see
----------------------
``\\Users\\<name>\\Desktop`` and ``\\Documents`` are writable by their owner too and are
not in the list, because the specification this implements names the five fragments
above. A binary launched from a user's Desktop is therefore ``other`` -- a known
under-reach, recorded here rather than silently widened.
"""

from __future__ import annotations

import re

USER_WRITABLE = "user-writable"
SYSTEM = "system"
PROGRAM_FILES = "program-files"
OTHER = "other"

PATH_CLASSES: tuple[str, ...] = (USER_WRITABLE, SYSTEM, PROGRAM_FILES, OTHER)

# Matched against a normalised, rooted path (lower case, back-slashes, one leading
# separator), so each fragment is a whole directory name and ``\\tempdata\\`` is not
# ``\\temp\\``.
_USER_WRITABLE_FRAGMENTS: tuple[str, ...] = (
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\programdata\\",
)
_PROGRAM_FILES_ROOTS: tuple[str, ...] = ("\\program files\\", "\\program files (x86)\\")
_SYSTEM_ROOT = "\\windows\\"

# NT object-manager and extended-length prefixes: ``\??\C:\...`` (how Sysmon sometimes
# records conhost) and ``\\?\C:\...``, optionally through ``GLOBALROOT``. Then a device
# volume (``\Device\HarddiskVolume3\...``), which names a volume, not a folder.
_NT_PREFIX = re.compile(r"^(?:\\\\\?\\|\\\?\?\\)(?:globalroot\\)?")
_DEVICE_VOLUME = re.compile(r"^\\?device\\harddiskvolume\d+(?=\\|$)")
_DRIVE = re.compile(r"^[a-z]:")

# The per-user segment of a profile path, so two users' copies of one per-user install
# are recognised as the same image. See `profile_neutral_path`.
_PROFILE_SEGMENT = re.compile(r"^([a-z]:)?\\users\\(?!public\\)[^\\]+\\")

# What a missing cell becomes on its way through pandas or a CSV.
_NO_PATH = frozenset({"", "nan", "none", "<na>", "nat"})


def _normalise(path: object) -> str:
    """Lower case, back-slashes, NT and device-volume prefixes removed; drive kept."""
    if path is None:
        return ""
    text = str(path).strip().strip('"').strip()
    if text.lower() in _NO_PATH:
        return ""
    text = text.replace("/", "\\").lower()
    text = _NT_PREFIX.sub("", text)
    return _DEVICE_VOLUME.sub("", text)


def _rooted(text: str) -> str:
    """A normalised path from its volume root: drive removed, one leading back-slash."""
    text = _DRIVE.sub("", text)
    return text if text.startswith("\\") else "\\" + text


def classify_path(path: object) -> str:
    """Return the class of ``path``: one of :data:`PATH_CLASSES`.

    Pure and total: every input, including ``""`` and ``None``, has a class (``other``).
    A caller that must tell "no path recorded" apart uses :func:`path_class`.
    """
    text = _normalise(path)
    if not text:
        return OTHER
    probe = _rooted(text)
    if any(fragment in probe for fragment in _USER_WRITABLE_FRAGMENTS):
        return USER_WRITABLE
    if probe.startswith(_PROGRAM_FILES_ROOTS):
        return PROGRAM_FILES
    if probe.startswith(_SYSTEM_ROOT):
        return SYSTEM
    return OTHER


def path_class(path: object) -> str:
    """:func:`classify_path`, except that a missing path has no class: ``""``.

    The form the agent layer shows a model, which must say "not recorded" rather than
    invent ``other`` for a row that carries no image path.
    """
    return classify_path(path) if _normalise(path) else ""


def profile_neutral_path(path: object) -> str:
    """The image path with the user-profile name replaced by ``*``, lower-cased.

    ``C:\\Users\\alice\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe`` and the
    same file under ``bob`` are one piece of software installed twice, not two rare
    binaries. Counting prevalence on the raw path makes every per-user install look
    unique to its host -- on the synthetic demo estate that alone turned five users'
    Teams into five "rare" images. ``Users\\Public`` is shared by design and is kept.

    NT and device-volume prefixes are removed first, so ``\\Device\\HarddiskVolume3\\
    Users\\alice\\...`` folds too (to ``\\users\\*\\...``: a device path does not say
    which drive letter the volume has, so it is not guessed).

    This is the identity prevalence is counted on; it is not a claim that the files are
    byte-identical (the hash, when a source carries one, is a separate observation).
    """
    return _PROFILE_SEGMENT.sub(lambda m: f"{m.group(1) or ''}\\users\\*\\", _normalise(path))


def image_name(path: object) -> str:
    """The file name of an image path, lower-cased (``""`` for an empty path)."""
    return _normalise(path).rsplit("\\", 1)[-1]
