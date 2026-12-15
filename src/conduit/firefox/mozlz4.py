"""Pure-Python LoopBudget and byte-cap bounded Mozilla ``mozLz40\\0`` decoder (INV-005)."""

from dataclasses import dataclass
from typing import Annotated, Final

import icontract
from jezz.guards import BudgetExceededError, LoopBudget, jezz_callable
from pydantic import Field

from conduit.domain import BoundedMozLz4Bytes

type BoundedMozLz4InputBytes = Annotated[bytes, Field(max_length=67_174_400)]
type BoundedMozLz4OutputBytes = Annotated[bytes, Field(max_length=67_108_864)]

MOZLZ4_MAGIC: Final[bytes] = b"mozLz40\x00"
_HEADER_LEN: Final[int] = 12
_LZ4_MIN_MATCH: Final[int] = 4


@dataclass(frozen=True)
class _Lz4DecodeCtx:
    payload: bytes
    expected_len: int
    max_bytes: int
    budget: LoopBudget


def _read_varint_len(ctx: _Lz4DecodeCtx, pos: int, initial: int) -> tuple[int, int]:
    total = initial
    if initial != 15:
        return total, pos
    end = len(ctx.payload)
    while pos < end:
        ctx.budget.tick()
        extra = ctx.payload[pos]
        pos += 1
        total += extra
        if extra != 255:
            return total, pos
    msg = "Truncated mozLz40 extended length varint."
    raise ValueError(msg)


def _enforce_output_budget(ctx: _Lz4DecodeCtx, current_len: int, addition_len: int) -> None:
    projected = current_len + addition_len
    if projected > ctx.max_bytes:
        msg = (
            f"mozLz40 stream expansion ({projected} bytes) exceeds "
            f"max_decompressed_bytes ceiling ({ctx.max_bytes}) (INV-005)."
        )
        raise BudgetExceededError(msg)
    if projected > ctx.expected_len:
        msg = (
            f"mozLz40 stream expansion ({projected} bytes) overruns declared "
            f"uncompressed header size ({ctx.expected_len}) (INV-005)."
        )
        raise BudgetExceededError(msg)


def _append_lz4_match(out: bytearray, offset: int, match_len: int) -> None:
    if offset <= 0 or offset > len(out):
        msg = f"Invalid mozLz40 match offset ({offset}) at output position {len(out)}."
        raise ValueError(msg)
    start = len(out) - offset
    if match_len <= offset:
        out.extend(out[start : start + match_len])
        return
    pattern = bytes(out[start:])
    full_repeats, remainder = divmod(match_len, offset)
    out.extend(pattern * full_repeats)
    if remainder:
        out.extend(pattern[:remainder])


def _decode_single_lz4_sequence(ctx: _Lz4DecodeCtx, pos: int, out: bytearray) -> int:
    end = len(ctx.payload)
    token = ctx.payload[pos]
    pos += 1
    lit_len, pos = _read_varint_len(ctx, pos, token >> 4)
    if pos + lit_len > end:
        msg = "Truncated mozLz40 literal slice."
        raise ValueError(msg)
    _enforce_output_budget(ctx, len(out), lit_len)
    out.extend(ctx.payload[pos : pos + lit_len])
    pos += lit_len
    if pos >= end:
        return pos
    if pos + 2 > end:
        msg = "Truncated mozLz40 16-bit match offset."
        raise ValueError(msg)
    offset = ctx.payload[pos] | (ctx.payload[pos + 1] << 8)
    pos += 2
    extra_match, pos = _read_varint_len(ctx, pos, token & 0x0F)
    match_len = extra_match + _LZ4_MIN_MATCH
    _enforce_output_budget(ctx, len(out), match_len)
    _append_lz4_match(out, offset, match_len)
    return pos


@jezz_callable
@icontract.ensure(lambda max_decompressed_bytes, result: len(result) <= max_decompressed_bytes)
def decompress_mozlz4_bytes(
    payload: BoundedMozLz4InputBytes,
    *,
    max_decompressed_bytes: BoundedMozLz4Bytes = 16_777_216,
) -> BoundedMozLz4OutputBytes:
    """Validate ``mozLz40\\0`` header and decode raw LZ4 block under LoopBudget & byte ceilings."""
    if len(payload) < _HEADER_LEN or payload[:8] != MOZLZ4_MAGIC:
        msg = "Invalid mozLz40 payload: expected 8-byte 'mozLz40\\x00' magic + 4-byte LE size."
        raise ValueError(msg)
    expected_len = int.from_bytes(payload[8:_HEADER_LEN], "little", signed=False)
    if expected_len > max_decompressed_bytes:
        msg = (
            f"mozLz40 header declares {expected_len} uncompressed bytes, exceeding "
            f"max_decompressed_bytes ({max_decompressed_bytes}) (INV-005)."
        )
        raise BudgetExceededError(msg)
    if expected_len == 0:
        if len(payload) != _HEADER_LEN:
            msg = "mozLz40 header declares 0 bytes with trailing compressed bytes."
            raise ValueError(msg)
        return b""

    end = len(payload)
    ctx = _Lz4DecodeCtx(
        payload=payload,
        expected_len=expected_len,
        max_bytes=max_decompressed_bytes,
        budget=LoopBudget(max_steps=max(16, (end - _HEADER_LEN) * 2 + 8)),
    )
    pos = _HEADER_LEN
    out = bytearray()
    while pos < end:
        ctx.budget.tick()
        pos = _decode_single_lz4_sequence(ctx, pos, out)
    if len(out) != expected_len:
        msg = f"mozLz40 decoded length ({len(out)}) mismatches header size ({expected_len})."
        raise ValueError(msg)
    return bytes(out)
