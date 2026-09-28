"""Find identity tokens that name a case's source, and alias host and user names.

When a holdout mixes datasets, a host name, user name, domain or profile path can mark
which dataset a case came from. Where the datasets also differ in label mix, the token
can then stand in for the label. A model that learned "hosts named like DEDALE's are
attacked" would score without investigating. :func:`source_identifying_tokens` lists
every identity token that occurs in the cases of exactly one source. It reports; it
does not decide.

:func:`alias_identities` replaces host and user names with neutral aliases, the same way
in every model-visible column: device and account columns, command lines, paths and
process GUIDs. :func:`alias_residue` then lists every original name still present.

Limits, stated here so nobody has to discover them:

* An alias hides the *style* of a name ("kali", "victim-dc"), not co-occurrence. A
  neutral alias used only by one source still identifies it. Build the mapping per
  source with :func:`identity_mapping` so both sources draw from the same alias pool
  (``HOST-01`` exists in each), then re-run the lint on the aliased slices. What is left
  is the residual that must be reported.
* ``source_ref`` and the ``source`` column are not aliased: native label refs resolve
  against ``source_ref``. ``ToolRegistry.get_events`` returns them in its payload, but
  the model-facing renderers print selected fields only, so they are never rendered into
  a prompt (pinned by ``test_provenance_columns_never_reach_the_model``). A native host
  name inside ``source_ref`` survives aliasing in the sealed bundle, which is one reason
  the bundle is not published.
* A name joined to other text by ``-`` or ``_`` (``ws-01-tool.exe``) is not matched,
  because those characters continue a name; :func:`alias_residue` uses the same rule
  and cannot see it.
* Only names in the mapping are replaced. SIDs, IP addresses and names inside encoded
  command lines are not identities this module knows about. :func:`alias_residue`
  catches only the original spellings.

Label words are the other leak: a lab that names a directory ``victim`` or a file
``payload.exe`` writes the label into the telemetry. :data:`LABEL_WORDS` is the one
declared list of such words, shared with the holdout-v1 injected-record lint.
:func:`normalise_label_words` rewrites them, generically and for every case of every
source, to stable neutral tokens in the model-visible free-text columns
(:data:`NORMALISED_COLUMNS`), and :func:`label_word_residue` lists what is left anywhere.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
from collections import defaultdict

from pandas.api.types import is_string_dtype

from ath.telemetry.loader import Telemetry

HOST_COLUMNS = ("device", "source_device")
USER_COLUMNS = ("user", "actor", "target_actor")
PATH_COLUMNS = ("command_line", "file_path", "process_name", "parent_process_name")
NOT_MODEL_VISIBLE = ("event_id", "timestamp", "event_type", "source", "source_ref")
"""Columns the lint does not scan and aliasing does not touch: identifiers, the loader
name and the native record pointer. ``get_events`` returns ``source`` and
``source_ref`` in its payload, but no renderer prints them into a prompt (see the module
docstring)."""

BUILTIN_ACCOUNTS = frozenset({
    "system", "local service", "network service", "localsystem", "anonymous logon",
    "dwm-1", "dwm-2", "dwm-3", "umfd-0", "umfd-1", "umfd-2", "umfd-3",
})
BUILTIN_PROFILES = frozenset({"public", "default", "default user", "all users"})
EMPTY = frozenset({"", "-", "nan", "none", "n/a", "<na>", "nat", "localhost", "127.0.0.1", "::1"})

_PROFILE = re.compile(r"(?i)\b([a-z]):\\users\\([^\\\"'\s]+)")
_HOME = re.compile(r"(?<![\w.])/home/([^/\"'\s]+)")
_BOUNDARY = r"(?<![A-Za-z0-9_-]){}(?![A-Za-z0-9_-])"
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _tables(telemetry: Telemetry):
    return {"process": telemetry.processes, "network": telemetry.network,
            "logon": telemetry.logons, "control": telemetry.controls}


def _values(frame, column):
    if column not in frame.columns or frame.empty:
        return []
    return [str(v).strip() for v in frame[column].dropna().unique() if str(v).strip().lower() not in EMPTY]


def _split_account(value):
    """``DOMAIN\\user`` and ``user@domain`` into (user, domain); a plain name has no domain."""
    if "\\" in value:
        domain, _, user = value.rpartition("\\")
        return user, domain
    if "@" in value and not value.startswith("system:"):
        user, _, domain = value.partition("@")
        return user, domain
    return value, ""


def identity_tokens(telemetry: Telemetry) -> dict:
    """``{(kind, lower-cased value): value}`` for hosts, users, domains and profile paths."""
    tokens = {}

    def add(kind, value):
        value = value.strip()
        if value and value.lower() not in EMPTY:
            tokens.setdefault((kind, value.lower()), value)

    for frame in _tables(telemetry).values():
        for column in HOST_COLUMNS:
            for value in _values(frame, column):
                if _IPV4.match(value) or ":" in value:
                    continue  # an address, not a name
                host, _, domain = value.partition(".")
                add("host", host)
                add("domain", domain)
        for column in USER_COLUMNS:
            for value in _values(frame, column):
                user, domain = _split_account(value)
                if user.endswith("$"):
                    add("host", user[:-1])  # a machine account names its host
                elif user.lower() not in BUILTIN_ACCOUNTS:
                    add("user", user)
                add("domain", domain)
        for column in PATH_COLUMNS:
            for value in _values(frame, column):
                for drive, name in _PROFILE.findall(value):
                    if name.lower() not in BUILTIN_PROFILES:
                        add("profile_path", f"{drive.upper()}:\\Users\\{name}")
                for name in _HOME.findall(value):
                    add("profile_path", f"/home/{name}")
    return tokens


def source_identifying_tokens(cases) -> dict:
    """Identity tokens found in the cases of exactly one source.

    ``cases`` yields ``(key, source_id, telemetry)``. With fewer than two sources the
    question does not apply, and the report says so instead of flagging every token.
    """
    seen = defaultdict(lambda: {"sources": set(), "cases": set(), "value": ""})
    sources = set()
    for key, source_id, telemetry in cases:
        sources.add(source_id)
        for token, value in identity_tokens(telemetry).items():
            record = seen[token]
            record["sources"].add(source_id)
            record["cases"].add(key)
            record["value"] = record["value"] or value
    report = {"scanned_columns": {"host": list(HOST_COLUMNS), "user_and_domain": list(USER_COLUMNS),
                                  "profile_path": list(PATH_COLUMNS)},
              "sources": sorted(sources), "tokens_seen": len(seen)}
    if len(sources) < 2:
        return {**report, "applicable": False, "identifying_tokens": [], "by_kind": {},
                "note": "fewer than two sources: no token can separate them"}
    flagged = sorted(
        ({"kind": kind, "value": record["value"], "source_id": next(iter(record["sources"])),
          "cases": sorted(record["cases"])}
         for (kind, _), record in seen.items() if len(record["sources"]) == 1),
        key=lambda t: (t["kind"], t["source_id"], t["value"].lower()))
    by_kind = defaultdict(int)
    for token in flagged:
        by_kind[token["kind"]] += 1
    return {**report, "applicable": True, "identifying_tokens": flagged, "by_kind": dict(sorted(by_kind.items()))}


def identity_mapping(telemetries, *, host_prefix="HOST", user_prefix="USER") -> dict:
    """Neutral aliases for every host and user name in ``telemetries``, numbered in
    case-insensitive sorted order, so the same names always get the same aliases.

    Call it once per source: each source then numbers from ``-01``, and the alias pools
    overlap across sources instead of marking them. Domains and profile paths are not
    mapped here; a profile path changes when its user name is aliased.
    """
    hosts, users = {}, {}
    for telemetry in telemetries:
        for (kind, lowered), value in identity_tokens(telemetry).items():
            if kind == "host":
                hosts.setdefault(lowered, value)
            elif kind == "user":
                users.setdefault(lowered, value)
    # One alias per spelling: a name seen as both host and user keeps its host alias.
    users = {k: v for k, v in users.items() if k not in hosts}
    mapping = {}
    for prefix, names in ((host_prefix, hosts), (user_prefix, users)):
        for number, lowered in enumerate(sorted(names), start=1):
            mapping[names[lowered]] = f"{prefix}-{number:02d}"
    return mapping


def seeded_identity_mapping(telemetries, *, extra_hosts=(), seed="", host_prefix="HOST",
                            user_prefix="USER") -> dict:
    """Like :func:`identity_mapping`, with alias numbers shuffled by a fixed ``seed``.

    Sorted numbering says something about the names: ``HOST-01`` sorts first. A seeded
    shuffle keeps the mapping deterministic (``random.Random`` seeded with a string is
    stable across runs and interpreters) without carrying the alphabetical order.
    ``extra_hosts`` adds host names seen outside ``telemetries`` (an estate baseline's
    host list), so everything the model can see is aliased with one mapping.
    """
    hosts, users = {}, {}
    for telemetry in telemetries:
        for (kind, lowered), value in identity_tokens(telemetry).items():
            if kind == "host":
                hosts.setdefault(lowered, value)
            elif kind == "user":
                users.setdefault(lowered, value)
    for host in extra_hosts:
        name = str(host).strip().split(".", 1)[0]
        if name and name.lower() not in EMPTY and not _IPV4.match(str(host)):
            hosts.setdefault(name.lower(), name)
    users = {k: v for k, v in users.items() if k not in hosts}
    mapping = {}
    for prefix, names in ((host_prefix, hosts), (user_prefix, users)):
        order = sorted(names)
        numbers = list(range(1, len(order) + 1))
        random.Random(f"{seed}|{prefix}").shuffle(numbers)
        width = max(2, len(str(len(order))))
        for lowered, number in zip(order, numbers, strict=True):
            mapping[names[lowered]] = f"{prefix}-{number:0{width}d}"
    return mapping


def aliaser(mapping):
    """``text -> text`` with every name in ``mapping`` replaced, by :func:`alias_identities`'
    rule. Non-strings pass through. The identity function for an empty mapping."""
    if not mapping:
        return lambda value: value
    lookup = {name.lower(): alias for name, alias in mapping.items()}
    pattern = _pattern(mapping)

    def rewrite(value):
        if not isinstance(value, str):
            return value
        return pattern.sub(lambda m: lookup[m.group(0).lower()], value)

    return rewrite


def residue_in_text(values, mapping) -> dict:
    """``{original name: occurrences}`` of mapped names still present in ``values``."""
    if not mapping:
        return {}
    pattern = _pattern(mapping)
    originals = {name.lower(): name for name in mapping}
    counts = defaultdict(int)
    for value in values:
        if isinstance(value, str):
            for match in pattern.finditer(value):
                counts[originals[match.group(0).lower()]] += 1
    return dict(sorted(counts.items()))


def _pattern(mapping):
    # Longest first, so a name that contains another is replaced whole.
    names = sorted(mapping, key=lambda n: (-len(n), n.lower()))
    return re.compile("|".join(_BOUNDARY.format(re.escape(n)) for n in names), re.IGNORECASE)


def _aliased_columns(frame):
    return [c for c in frame.columns if c not in NOT_MODEL_VISIBLE and is_string_dtype(frame[c])]


def alias_identities(telemetry: Telemetry, mapping: dict) -> Telemetry:
    """A copy of ``telemetry`` with every name in ``mapping`` replaced by its alias.

    Matching ignores case and respects name boundaries: letters, digits, ``_`` and
    ``-`` continue a name, anything else ends it. So ``WS1`` is replaced in
    ``WS1.corp.local``, ``CORP\\WS1$`` and ``C:\\Users\\WS1\\x`` but not in ``WS10``.
    Every model-visible text column is rewritten, command lines, paths and process
    GUIDs included. Identifiers, timestamps and ``source_ref`` are untouched.
    """
    if not mapping:
        return telemetry
    rewrite = aliaser(mapping)
    tables = {}
    for name, frame in _tables(telemetry).items():
        frame = frame.copy()
        for column in _aliased_columns(frame):
            frame[column] = frame[column].map(rewrite).astype(frame[column].dtype)
        tables[name] = frame
    return Telemetry(processes=tables["process"], network=tables["network"],
                     logons=tables["logon"], controls=tables["control"])


def alias_residue(telemetry: Telemetry, mapping: dict) -> list[dict]:
    """Every original name from ``mapping`` still present in a model-visible column of
    ``telemetry`` (normally an aliased one), with where and how often. Empty means no
    original spelling survived; it does not mean the case is unidentifiable."""
    if not mapping:
        return []
    pattern = _pattern(mapping)
    counts = defaultdict(int)
    for table, frame in _tables(telemetry).items():
        for column in _aliased_columns(frame):
            for value in frame[column].dropna():
                if isinstance(value, str):
                    for match in pattern.finditer(value):
                        counts[(match.group(0).lower(), table, column)] += 1
    originals = {name.lower(): name for name in mapping}
    return [{"name": originals[name], "table": table, "column": column, "occurrences": n}
            for (name, table, column), n in sorted(counts.items())]


# -- label words --------------------------------------------------------------------------

_LABEL_WORD_REASONS: dict[str, str] = {
    # The verdict itself, or a verdict word.
    "malicious": "the malicious label, verbatim",
    "benign": "the benign label, verbatim",
    "suspicious": "an analyst's verdict word",
    "legit": "an analyst's verdict word (benign)",
    "sanctioned": "marks activity as authorised, i.e. benign",
    "evil": "lab and tooling slang for the attacker side (evil.exe, evil-winrm)",
    # Who did it, or to whom.
    "attack": "names the activity as an attack",
    "attacker": "names the actor as the attacker",
    "adversary": "names the actor as the attacker",
    "victim": "lab naming for the targeted host, user or directory",
    "compromise": "names a host or account as breached",
    "compromised": "names a host or account as breached",
    "infected": "names a host as breached",
    "threat": "names the activity or actor as a threat (linted only, see LABEL_WORDS_NOT_NORMALISED)",
    # How it was done: exercise and offensive-tooling vocabulary.
    "pentest": "names the activity as an attack exercise",
    "redteam": "names the activity as an attack exercise",
    "red-team": "names the activity as an attack exercise",
    "test": "names the activity as a test run (linted only, see LABEL_WORDS_NOT_NORMALISED)",
    "hack": "names the activity as an intrusion",
    "exploit": "names a file or step as the exploit",
    "payload": "names a file as the attacker's payload",
    "implant": "names a file as the attacker's implant",
    "backdoor": "names a file or account as a backdoor",
    "beacon": "names a file or connection as a C2 beacon",
    "c2": "names a host or channel as command-and-control",
}
LABEL_WORDS: tuple[str, ...] = tuple(_LABEL_WORD_REASONS)
"""Words that, written into telemetry, say what the label is. The one declared list:
the holdout-v1 injected-record lint (``scripts/holdout_scenarios.py``) and
:func:`normalise_label_words` both read it, and each word's reason is beside it in
``_LABEL_WORD_REASONS``. Generic vocabulary, not a list tuned to any case set.

Dataset and lab names (``dmevals``, ``otrf``, ``mordor``) are deliberately absent: they
say which source a case came from, not which label it has, and are handled by identity
aliasing and the builders' dataset-token reports."""

LABEL_WORDS_NOT_NORMALISED: dict[str, str] = {
    "test": ("Linted, never rewritten. Legitimate names carry it as a whole word all the time: "
             "Kubernetes CI namespaces and pods (test-lb-*, e2e.test), pytest and unittest runs, "
             "test-signing and QA tooling. Rewriting it would alter ordinary benign telemetry far "
             "more often than it would hide a label."),
    "threat": ("Linted, never rewritten. It is part of standard security-product paths and names "
               "on ordinary hosts (Windows Defender Advanced Threat Protection, its MsSense "
               "service, Threat-Intelligence event providers), so rewriting it would change the "
               "product's own paths on every onboarded host."),
}
"""Label words the lint reports but :func:`normalise_label_words` leaves alone, and why."""

NORMALISED_LABEL_WORDS: tuple[str, ...] = tuple(w for w in LABEL_WORDS if w not in LABEL_WORDS_NOT_NORMALISED)
"""The words :func:`normalise_label_words` rewrites by default."""

NORMALISED_COLUMNS: dict[str, tuple[str, ...]] = {
    "process": ("device", "user", "process_name", "parent_process_name", "command_line", "file_path"),
    "network": ("device", "user", "process_name", "remote_url"),
    "logon": ("device", "user", "source_device"),
    "control": ("device", "user", "actor", "actor_groups", "target_actor", "role_ref",
                "resource_name", "resource_namespace"),
}
"""The model-visible free-text columns label words are rewritten in. Everything else is
left as recorded: ``event_id``, ``source_ref`` and ``source`` (identity and native ref
resolution), process GUIDs and PIDs (instance identity), hashes and signers, and closed
vocabularies (``verb``, ``resource_type``, ``decision``, ``action``, ``protocol``). A label
word inside a GUID's ``start:<device>|...`` key or a ``source_ref`` therefore survives,
and :func:`label_word_residue` reports it."""

LABEL_WORD_RULE = (
    "Whole words only, case-insensitive: a word is bounded by anything that is not an ASCII "
    "letter or digit (path separators, spaces, punctuation, '-', '_', start and end), so "
    "'victim' matches in '\\victim\\', 'victim.dll' and 'victim-dc' but not in 'victimization', "
    "and 'c2' does not match in 'c2c'. Each word becomes 'word-' plus the first four hex digits "
    "of sha256(word): the same token in every case, column and baseline of every source.")


def label_word_token(word: str) -> str:
    """The neutral token ``word`` is rewritten to: stable across runs, cases and sources."""
    return f"word-{hashlib.sha256(word.lower().encode('utf-8')).hexdigest()[:4]}"


def label_words_sha256(words) -> str:
    """The sha256 of a word list as sealed: a compact JSON array, in declared order."""
    return hashlib.sha256(json.dumps(list(words), separators=(",", ":")).encode("utf-8")).hexdigest()


def label_word_pattern(words) -> re.Pattern:
    """One case-insensitive whole-word pattern for ``words`` (:data:`LABEL_WORD_RULE`)."""
    ordered = sorted({w.lower() for w in words}, key=lambda w: (-len(w), w))
    if not ordered:
        raise ValueError("label_word_pattern needs at least one word")
    return re.compile("|".join(rf"(?<![A-Za-z0-9]){re.escape(w)}(?![A-Za-z0-9])" for w in ordered),
                      re.IGNORECASE)


def label_word_rewriter(words=NORMALISED_LABEL_WORDS, counts=None):
    """``text -> text`` with every whole-word occurrence of ``words`` replaced by its
    :func:`label_word_token`; each replacement adds one to ``counts[word]`` when a dict
    is given. Non-strings pass through."""
    tokens = {w.lower(): label_word_token(w) for w in words}
    if len(set(tokens.values())) != len(tokens):
        raise ValueError("two label words share a token; lengthen the token")
    pattern = label_word_pattern(words)

    def replace(match):
        word = match.group(0).lower()
        if counts is not None:
            counts[word] = counts.get(word, 0) + 1
        return tokens[word]

    def rewrite(value):
        return pattern.sub(replace, value) if isinstance(value, str) else value

    return rewrite


def normalise_label_words(telemetry: Telemetry, words=NORMALISED_LABEL_WORDS) -> tuple[Telemetry, dict]:
    """A copy of ``telemetry`` with label words rewritten, and ``{word: replacements}``.

    Only :data:`NORMALISED_COLUMNS` are rewritten; identifiers, ``source_ref`` and
    instance identities are untouched, so refs resolved before still resolve after. A
    word's token is the same everywhere, so a path or host that carried a label word is
    still one consistent name across rows, cases and the source's baseline.
    """
    counts: dict[str, int] = {}
    rewrite = label_word_rewriter(words, counts)
    tables = {}
    for name, frame in _tables(telemetry).items():
        frame = frame.copy()
        for column in NORMALISED_COLUMNS[name]:
            if column in frame.columns and is_string_dtype(frame[column]):
                frame[column] = frame[column].map(rewrite).astype(frame[column].dtype)
        tables[name] = frame
    normalised = Telemetry(processes=tables["process"], network=tables["network"],
                           logons=tables["logon"], controls=tables["control"])
    return normalised, dict(sorted(counts.items()))


def label_word_residue(telemetry: Telemetry, words=LABEL_WORDS) -> list[dict]:
    """Every whole-word occurrence of ``words`` left in *any* text column of
    ``telemetry`` -- ``source_ref``, GUIDs and the columns the normaliser skips included --
    with where and how often: the label-word lint, run after normalisation."""
    pattern = label_word_pattern(words)
    counts = defaultdict(int)
    for table, frame in _tables(telemetry).items():
        for column in frame.columns:
            if column in ("event_id", "timestamp") or not is_string_dtype(frame[column]):
                continue
            for value in frame[column].dropna():
                if isinstance(value, str):
                    for match in pattern.finditer(value):
                        counts[(match.group(0).lower(), table, column)] += 1
    return [{"word": word, "table": table, "column": column, "occurrences": n}
            for (word, table, column), n in sorted(counts.items())]


def label_word_counts_in_text(values, words=LABEL_WORDS) -> dict:
    """``{word: occurrences}`` of ``words`` in the strings of ``values``."""
    pattern = label_word_pattern(words)
    counts = defaultdict(int)
    for value in values:
        if isinstance(value, str):
            for match in pattern.finditer(value):
                counts[match.group(0).lower()] += 1
    return dict(sorted(counts.items()))
