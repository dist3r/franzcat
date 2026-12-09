"""
Field-fuzzer core logic (UI-free, no Qt, no Kafka).

A "sample message" is the JSON object the randomizer builds from an Avro
schema. The fuzzer takes that sample, picks target fields in it, and replaces
their values with payloads taken from a user-supplied file, producing a stream
of messages. Everything here is pure data manipulation so it can be unit
tested without a broker or a running UI.

Key pieces:
  * MARKER                  — reserved value that marks a field for fuzzing
  * collect_targets()       — target fields for a mode ("all" / "marked")
  * validate_structure()    — edited sample still matches the schema shape
  * load_payloads()         — read the payload file into a list of lines
  * build_record()          — assign payloads to targets, with type coercion
"""

import json
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path

# Reserved marker. Change here to change it everywhere.
MARKER = "<<FUZZ>>"

# Field-selection modes
MODE_ALL = "all"
MODE_MARKED = "marked"

# Payload-assignment strategies
STRATEGY_SAME = "same"              # one payload across every field, per message
STRATEGY_SEQUENTIAL = "sequential"  # consecutive lines across fields
STRATEGY_RANDOM = "random"          # independent random line per field

# Avro primitive leaf types targeted by "fuzz all fields".
PRIMITIVE_TYPES = frozenset(
    {"string", "int", "long", "float", "double", "bytes", "boolean"}
)
# Leaf types whose value is a string already, so a text payload needs no coercion.
_STRINGY = frozenset({"string", "enum"})


@dataclass(frozen=True)
class Target:
    path: tuple          # tuple of str (record field) / int (array index) / str (map key)
    avro_type: str       # resolved Avro type name at that path


@dataclass(frozen=True)
class Bypass:
    path: str            # rendered path
    declared_type: str
    raw: str             # raw payload value written despite the type mismatch


# ── schema helpers ───────────────────────────────────────────

def _type_name(schema) -> str | None:
    """Resolved Avro type name of a schema fragment (str / dict / union list)."""
    if isinstance(schema, str):
        return schema
    if isinstance(schema, list):
        return "union"
    if isinstance(schema, dict):
        t = schema.get("type")
        if isinstance(t, str):
            # a dict-wrapped primitive/named complex, e.g. {"type": "int", ...}
            if t in ("record", "array", "map", "enum", "fixed"):
                return t
            return t
        if isinstance(t, list):
            return "union"
        if isinstance(t, dict):
            return _type_name(t)
    return None


def _union_list(schema) -> list:
    if isinstance(schema, list):
        return schema
    if isinstance(schema, dict) and isinstance(schema.get("type"), list):
        return schema["type"]
    return [schema]


def _fields(schema) -> list:
    return schema.get("fields", []) if isinstance(schema, dict) else []


def _items(schema):
    return schema.get("items") if isinstance(schema, dict) else None


def _values(schema):
    return schema.get("values") if isinstance(schema, dict) else None


def _json_kind(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):       # bool before int: bool is an int subclass
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, dict):
        return "dict"
    if isinstance(value, list):
        return "list"
    return "other"


def _kind_name(value) -> str:
    return {
        "null": "null", "bool": "boolean", "int": "number", "float": "number",
        "str": "string", "dict": "object", "list": "array",
    }.get(_json_kind(value), "value")


def _kind_matches(kind: str, tname: str) -> bool:
    if kind == "null":
        return tname == "null"
    if kind == "bool":
        return tname == "boolean"
    if kind == "int":
        return tname in ("int", "long", "float", "double")
    if kind == "float":
        return tname in ("float", "double")
    if kind == "str":
        return tname in ("string", "enum", "bytes", "fixed")
    if kind == "dict":
        return tname in ("record", "map")
    if kind == "list":
        return tname == "array"
    return False


def _first_non_null(types: list):
    """First non-null branch of a union (its declared type), or null if all-null."""
    for t in types:
        if _type_name(t) != "null":
            return t
    return types[0]


def _select_branch(types: list, value):
    """
    Pick the union branch a value belongs to. The marker (a string) selects a
    string branch if present, otherwise the first non-null branch, so a marker
    on a non-string field still resolves to that field's real type.
    """
    non_null = [t for t in types if _type_name(t) != "null"]
    if value is None:
        if any(_type_name(t) == "null" for t in types):
            return "null"
        return non_null[0] if non_null else "null"
    kind = _json_kind(value)
    for t in types:
        if _kind_matches(kind, _type_name(t)):
            return t
    return non_null[0] if non_null else types[0]


# ── target collection ────────────────────────────────────────

def collect_targets(schema, sample, mode: str) -> list[Target]:
    """
    Targets for a sample message, in document order (depth-first).

    MODE_ALL     — every primitive leaf of a record (descends into nested
                   records, but NOT into array elements or map values).
    MODE_MARKED  — every leaf whose value equals MARKER, anywhere in the
                   message (descends into arrays and maps too).

    The Avro type recorded for each target comes from the schema, so a marker
    placed on an int field is reported with type "int".
    """
    targets: list[Target] = []
    marked = mode == MODE_MARKED

    def walk(sch, value, path):
        tname = _type_name(sch)

        if tname == "union":
            types = _union_list(sch)
            # "all fields" targets a nullable primitive by its declared (non-null)
            # type even when the sample value is null; "marked" follows the value
            # (the marker, or a concrete choice) to the branch it belongs to.
            branch = _select_branch(types, value) if marked else _first_non_null(types)
            walk(branch, value, path)
            return

        if tname == "record":
            if isinstance(value, dict):
                for f in _fields(sch):
                    name = f.get("name")
                    if name in value:
                        walk(f.get("type"), value[name], path + (name,))
            return

        if tname == "array":
            if marked and isinstance(value, list):
                for i, v in enumerate(value):
                    walk(_items(sch), v, path + (i,))
            return

        if tname == "map":
            if marked and isinstance(value, dict):
                for k, v in value.items():
                    walk(_values(sch), v, path + (k,))
            return

        # leaf: primitive / enum / fixed / null
        if marked:
            if value == MARKER:
                targets.append(Target(path, tname))
        elif tname in PRIMITIVE_TYPES:
            targets.append(Target(path, tname))

    walk(schema, sample, ())
    return targets


# ── structural validation ────────────────────────────────────

def validate_structure(schema, value) -> list[str]:
    """
    Check an edited sample still matches the schema's *structure*. Value edits
    (including the marker in place of any value) are allowed; structural
    changes — added/removed record fields, a scalar turned into an object or
    array (or vice versa) — are reported as messages. Empty list means valid.
    """
    errors: list[str] = []

    def check(sch, val, path, is_root):
        # the marker is an intentional fuzz placeholder for any value, but the
        # whole message may not be replaced by it — the top level must match.
        if val == MARKER and not is_root:
            return

        tname = _type_name(sch)

        if tname == "union":
            types = _union_list(sch)
            if val is None:
                if not any(_type_name(t) == "null" for t in types):
                    errors.append(f"{render_path(path)}: null is not allowed here")
                return
            check(_select_branch(types, val), val, path, is_root)
            return

        if tname == "record":
            if not isinstance(val, dict):
                errors.append(
                    f"{render_path(path)}: expected an object (record "
                    f"{sch.get('name', '') if isinstance(sch, dict) else ''}), "
                    f"got {_kind_name(val)}"
                )
                return
            names = [f.get("name") for f in _fields(sch)]
            vkeys, fset = set(val), set(names)
            missing, extra = fset - vkeys, vkeys - fset
            if missing:
                errors.append(f"{render_path(path)}: missing field(s) {sorted(missing)}")
            if extra:
                errors.append(f"{render_path(path)}: unexpected field(s) {sorted(extra)}")
            for f in _fields(sch):
                if f.get("name") in val:
                    check(f.get("type"), val[f["name"]], path + (f["name"],), False)
            return

        if tname == "array":
            if not isinstance(val, list):
                errors.append(f"{render_path(path)}: expected an array, got {_kind_name(val)}")
                return
            for i, v in enumerate(val):
                check(_items(sch), v, path + (i,), False)
            return

        if tname == "map":
            if not isinstance(val, dict):
                errors.append(f"{render_path(path)}: expected an object (map), got {_kind_name(val)}")
                return
            for k, v in val.items():
                check(_values(sch), v, path + (k,), False)
            return

        # scalar schema position (primitive / enum / fixed / null)
        if isinstance(val, (dict, list)):
            errors.append(
                f"{render_path(path)}: expected a scalar ({tname}), got {_kind_name(val)}"
            )

    check(schema, value, (), True)
    return errors


# ── payloads ─────────────────────────────────────────────────

def load_payloads(path: str) -> list[str]:
    """
    Read a payload file: plain text, one payload per line, empty lines skipped.
    Whitespace-only lines are kept (whitespace is a valid fuzz input). Raises
    FileNotFoundError / ValueError / OSError with a clear message on failure.
    """
    p = Path(path).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"payload file does not exist: {p}")
    if not p.is_file():
        raise ValueError(f"payload path is not a file: {p}")
    text = p.read_text(encoding="utf-8", errors="replace")
    lines = [ln for ln in text.splitlines() if ln != ""]
    if not lines:
        raise ValueError("payload file contains no non-empty lines")
    return lines


# ── path utilities ───────────────────────────────────────────

def render_path(path: tuple) -> str:
    """Human-readable field path, e.g. ``order.items[0].name``."""
    out = ""
    for p in path:
        if isinstance(p, int):
            out += f"[{p}]"
        else:
            out += f".{p}" if out else str(p)
    return out or "(root)"


def set_at(obj, path: tuple, value) -> None:
    """Set the value at a path (which must already exist in obj)."""
    cur = obj
    for p in path[:-1]:
        cur = cur[p]
    cur[path[-1]] = value


# ── coercion + message building ──────────────────────────────

def coerce(raw: str, avro_type: str):
    """
    Coerce a text payload to a field's declared Avro type.
    Returns (value, ok). ok is False when coercion is not possible — the caller
    then writes the raw value and records a type-coercion bypass.
    """
    if avro_type in _STRINGY:
        return raw, True
    if avro_type in ("int", "long"):
        try:
            return int(raw.strip()), True
        except (ValueError, AttributeError):
            return raw, False
    if avro_type in ("float", "double"):
        try:
            return float(raw.strip()), True
        except (ValueError, AttributeError):
            return raw, False
    if avro_type == "boolean":
        s = raw.strip().lower()
        if s in ("true", "1", "yes", "y", "t"):
            return True, True
        if s in ("false", "0", "no", "n", "f"):
            return False, True
        return raw, False
    # bytes / fixed / null / record / array / map, etc. — no text coercion
    return raw, False


def build_record(baseline: dict, targets: list[Target], assignment: dict):
    """
    Build one fuzzed message from the baseline sample.

    ``assignment`` maps a target's path (tuple) to the raw payload string for
    it. Each target's value is coerced to its Avro type; where coercion is not
    possible the raw string is written anyway (intentional type-mismatch fuzz)
    and reported as a Bypass. Returns (record, list[Bypass]).
    """
    record = deepcopy(baseline)
    bypasses: list[Bypass] = []
    for t in targets:
        raw = assignment[t.path]
        value, ok = coerce(raw, t.avro_type)
        set_at(record, t.path, value)
        if not ok:
            bypasses.append(Bypass(render_path(t.path), t.avro_type, raw))
    return record, bypasses


# ── strategy assignment (one message worth of field→payload) ──

def assign_same(payloads, targets, cursor):
    """STRATEGY_SAME: one payload for every field; cursor advances by 1."""
    payload = payloads[cursor % len(payloads)]
    mapping = {t.path: payload for t in targets}
    return mapping, cursor + 1


def assign_sequential(payloads, targets, cursor):
    """STRATEGY_SEQUENTIAL: consecutive lines across fields; cursor advances by field count."""
    n = len(payloads)
    mapping = {t.path: payloads[(cursor + i) % n] for i, t in enumerate(targets)}
    return mapping, cursor + len(targets)


def assign_random(payloads, targets, rng):
    """STRATEGY_RANDOM: an independent random line per field."""
    n = len(payloads)
    return {t.path: payloads[rng.randrange(n)] for t in targets}


def mapping_to_str(mapping: dict) -> dict:
    """Render a path→payload mapping with human-readable string paths (for logging)."""
    return {render_path(p): v for p, v in mapping.items()}
