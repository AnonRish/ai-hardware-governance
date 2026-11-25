"""Schema-driven codecs for the Extension A cross-layer messages (``specs/protocol_schema.json``).

The JSON schema is normative (ARCHITECTURE.md §10). This module loads it, checks its internal consistency
(fields contiguous, non-overlapping, covering the whole message), and encodes/decodes message bodies field by
field, so the Python layouts *are* the schema's. The enumerations used across the code base are defined as
``IntEnum`` classes here and checked against the schema when the module is imported: a disagreement raises
``SchemaError`` and nothing that depends on the protocol can run.
"""

from __future__ import annotations

import json
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from functools import cache
from pathlib import Path

from hwgov.sim.toolchain import repo_root

SCHEMA_PATH = Path("specs") / "protocol_schema.json"

FieldValue = int | bytes | tuple[int, ...]


class SchemaError(ValueError):
    """The schema is malformed, or a value does not fit its field."""


class WorkloadClass(IntEnum):
    EXTERNAL_INFERENCE = 0
    SAFEGUARD_MONITOR = 1
    INTERNAL_INFERENCE_NONCAP = 2
    NARROW_PRODUCT_DEV = 3
    NON_CAP_SAFETY_RND = 4
    CAPABILITIES_RND = 5
    UNKNOWN_OR_AMBIGUOUS = 6
    RESERVED_7 = 7


class EnforcementMode(IntEnum):
    LEGACY_QUORUM_BRICK = 0
    ANNEX_C_CYCLE_LEASE = 1
    VCAD_QUOTA_GATED = 2


class KeyProfile(IntEnum):
    DOMESTIC_STATE = 1
    INTERNATIONAL_AGENCY = 2
    MULTI_PARTY_QUORUM = 3


class LagPolicy(IntEnum):
    NONE = 0
    INTERNAL_LAG = 1
    UNIFORM_LAG = 2
    INTERNAL_LAG_SAFETY_CARVEOUT = 3


class SuspensionArticle(IntEnum):
    ART_6_ENFORCEMENT = 6
    ART_7_11_CERTIFICATE_SUSPENSION = 7
    ART_8_EMERGENCY = 8
    ART_16_PROVISIONAL_MEASURE = 16


_ENUM_CLASSES: dict[str, type[IntEnum]] = {
    "workload_class": WorkloadClass,
    "enforcement_mode": EnforcementMode,
    "key_profile": KeyProfile,
    "lag_policy": LagPolicy,
    "suspension_article": SuspensionArticle,
}

_INT_SIZES = {"u8": 1, "u32": 4, "u64": 8}
_STRUCT = {"u8": ">B", "u32": ">I", "u64": ">Q"}


@dataclass(frozen=True)
class FieldSpec:
    name: str
    offset: int
    size: int
    type: str
    magic: bytes | None = None
    enum: str | None = None
    allowed: tuple[int, ...] | None = None
    minimum: int | None = None
    message: str | None = None


@dataclass(frozen=True)
class MessageSpec:
    name: str
    size: int
    context: bytes | None
    fields: tuple[FieldSpec, ...]

    def field(self, name: str) -> FieldSpec:
        for spec in self.fields:
            if spec.name == name:
                return spec
        raise KeyError(f"{self.name} has no field {name!r}")

    @property
    def magic(self) -> bytes:
        first = self.fields[0]
        if first.magic is None:
            raise SchemaError(f"{self.name} does not start with a magic")
        return first.magic


@dataclass(frozen=True)
class ProtocolSchema:
    version: int
    messages: Mapping[str, MessageSpec]
    enums: Mapping[str, Mapping[str, int]]
    capabilities_classes: frozenset[int]
    internal_classes: frozenset[int]
    safety_carveout_classes: frozenset[int]
    constants: Mapping[str, int]
    kdf: Mapping[str, str]

    def message(self, name: str) -> MessageSpec:
        return self.messages[name]


def _field(raw: Mapping[str, object]) -> FieldSpec:
    name, ftype = str(raw["name"]), str(raw["type"])
    offset, size = raw["offset"], raw["size"]
    if not isinstance(offset, int) or not isinstance(size, int) or size <= 0 or offset < 0:
        raise SchemaError(f"field {name}: bad offset/size")
    magic = None
    if ftype == "magic":
        value = str(raw["value"]).encode("ascii")
        if len(value) != size:
            raise SchemaError(f"field {name}: magic length {len(value)} != size {size}")
        magic = value
    elif ftype in _INT_SIZES and _INT_SIZES[ftype] != size:
        raise SchemaError(f"field {name}: {ftype} must be {_INT_SIZES[ftype]} bytes")
    elif ftype == "u64[8]" and size != 64:
        raise SchemaError(f"field {name}: u64[8] must be 64 bytes")
    elif ftype not in {"bytes", "message", "u64[8]", *_INT_SIZES}:
        raise SchemaError(f"field {name}: unknown type {ftype}")
    allowed = raw.get("allowed")
    minimum = raw.get("min")
    return FieldSpec(
        name=name,
        offset=offset,
        size=size,
        type=ftype,
        magic=magic,
        enum=str(raw["enum"]) if "enum" in raw else None,
        allowed=tuple(int(v) for v in allowed) if isinstance(allowed, list) else None,
        minimum=int(minimum) if isinstance(minimum, int) else None,
        message=str(raw["message"]) if "message" in raw else None,
    )


def _message(name: str, raw: Mapping[str, object]) -> MessageSpec:
    size = raw["size"]
    if not isinstance(size, int):
        raise SchemaError(f"{name}: size must be an integer")
    fields_raw = raw["fields"]
    if not isinstance(fields_raw, list):
        raise SchemaError(f"{name}: fields must be a list")
    fields = tuple(_field(f) for f in fields_raw)
    position = 0
    for spec in fields:
        if spec.offset != position:
            raise SchemaError(
                f"{name}.{spec.name}: offset {spec.offset}, expected {position} (gap or overlap)"
            )
        position += spec.size
    if position != size:
        raise SchemaError(f"{name}: fields cover {position} bytes, size is {size}")
    if fields[0].type != "magic" or fields[0].offset != 0:
        raise SchemaError(f"{name}: must start with a magic at offset 0")
    context = raw.get("context")
    return MessageSpec(name, size, str(context).encode("ascii") if context else None, fields)


@cache
def load_schema(path: Path | None = None) -> ProtocolSchema:
    """Load and validate the protocol schema (cached)."""
    source = path or (repo_root() / SCHEMA_PATH)
    raw = json.loads(source.read_text(encoding="utf-8"))
    messages = {name: _message(name, spec) for name, spec in raw["messages"].items()}
    for spec in messages.values():
        for field_spec in spec.fields:
            if field_spec.type == "message":
                inner = messages.get(field_spec.message or "")
                if inner is None or inner.size != field_spec.size:
                    raise SchemaError(f"{spec.name}.{field_spec.name}: nested message size mismatch")
    enums_raw = raw["enums"]
    enums: dict[str, dict[str, int]] = {
        key: {k: int(v) for k, v in value.items()}
        for key, value in enums_raw.items()
        if isinstance(value, dict)
    }
    schema = ProtocolSchema(
        version=int(raw["version"]),
        messages=messages,
        enums=enums,
        capabilities_classes=frozenset(int(c) for c in enums_raw["capabilities_classes"]),
        internal_classes=frozenset(int(c) for c in enums_raw["internal_classes"]),
        safety_carveout_classes=frozenset(int(c) for c in enums_raw["safety_carveout_classes"]),
        constants={k: int(v) for k, v in raw["constants"].items()},
        kdf={k: str(v) for k, v in raw["kdf"].items()},
    )
    _check_enums(schema)
    return schema


def _check_enums(schema: ProtocolSchema) -> None:
    for key, cls in _ENUM_CLASSES.items():
        expected = {member.name: int(member.value) for member in cls}
        if schema.enums.get(key) != expected:
            raise SchemaError(f"enum {key}: Python {expected} != schema {schema.enums.get(key)}")


def encode(spec: MessageSpec, values: Mapping[str, FieldValue]) -> bytes:
    """Encode a message body from field values (magic fields are filled in automatically)."""
    out = bytearray()
    for field_spec in spec.fields:
        if field_spec.type == "magic":
            assert field_spec.magic is not None
            out += field_spec.magic
            continue
        value = values[field_spec.name]
        out += _encode_field(spec.name, field_spec, value)
    if len(out) != spec.size:
        raise SchemaError(f"{spec.name}: encoded {len(out)} bytes, expected {spec.size}")
    return bytes(out)


def _encode_field(message: str, field_spec: FieldSpec, value: FieldValue) -> bytes:
    where = f"{message}.{field_spec.name}"
    if field_spec.type in _INT_SIZES:
        if not isinstance(value, int) or isinstance(value, bool):
            raise SchemaError(f"{where}: integer expected")
        if not 0 <= value < 1 << (8 * field_spec.size):
            raise SchemaError(f"{where}: {value} out of range for {field_spec.type}")
        return struct.pack(_STRUCT[field_spec.type], value)
    if field_spec.type == "u64[8]":
        if not isinstance(value, tuple) or len(value) != 8:
            raise SchemaError(f"{where}: eight integers expected")
        if any(not 0 <= v < 1 << 64 for v in value):
            raise SchemaError(f"{where}: element out of range")
        return struct.pack(">8Q", *value)
    if not isinstance(value, bytes) or len(value) != field_spec.size:
        raise SchemaError(f"{where}: {field_spec.size} bytes expected")
    return value


def decode(spec: MessageSpec, data: bytes) -> dict[str, FieldValue]:
    """Decode an exact-length message body; checks magic and length (semantic checks are the caller's)."""
    if len(data) != spec.size:
        raise SchemaError(f"{spec.name}: {len(data)} bytes, expected {spec.size}")
    values: dict[str, FieldValue] = {}
    for field_spec in spec.fields:
        chunk = data[field_spec.offset : field_spec.offset + field_spec.size]
        if field_spec.type == "magic":
            if chunk != field_spec.magic:
                raise SchemaError(f"{spec.name}: bad magic {chunk!r}")
            continue
        if field_spec.type in _INT_SIZES:
            (values[field_spec.name],) = struct.unpack(_STRUCT[field_spec.type], chunk)
        elif field_spec.type == "u64[8]":
            values[field_spec.name] = tuple(struct.unpack(">8Q", chunk))
        else:
            values[field_spec.name] = bytes(chunk)
    return values


def layout_lines(schema: ProtocolSchema | None = None) -> list[str]:
    """Flat ``MESSAGE.FIELD offset size type`` lines (consumed by the Rust layout test)."""
    current = schema or load_schema()
    lines = []
    for name in sorted(current.messages):
        spec = current.messages[name]
        lines.append(f"{name} size {spec.size}")
        lines.extend(f"{name}.{f.name} {f.offset} {f.size} {f.type}" for f in spec.fields)
    return lines


SCHEMA = load_schema()
