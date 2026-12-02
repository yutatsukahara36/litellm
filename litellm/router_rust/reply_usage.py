"""The tokens an answer used, read off any answer shape the router serves, for router-core to count."""

from typing import Final

from pydantic import BaseModel, ConfigDict, NonNegativeInt

from litellm.litellm_core_utils.core_helpers import as_str_mapping
from litellm.llms.anthropic.chat.transformation import AnthropicConfig
from litellm.router_utils.pre_call_checks.io_token_rate_limit_check import response_io_usage, usage_io_split


class IoUsage(BaseModel):
    """router-core's ``IoUsage``: input tokens less prompt-cache reads, and output tokens."""

    model_config = ConfigDict(frozen=True)

    input: NonNegativeInt
    output: NonNegativeInt


class TokensUsed(BaseModel):
    """router-core's ``TokensUsed``."""

    model_config = ConfigDict(frozen=True)

    total: NonNegativeInt
    io: IoUsage | None = None


def reply_tokens(reply: object) -> TokensUsed | None:
    """The tokens ``reply`` reports in its ``usage``, an attribute or a key, with their input/output split
    when it has one. ``None`` when it reports neither."""
    used: Final = usage_tokens(_field(reply, "usage"))
    split: Final = response_io_usage(reply)
    if split is None:
        return used
    return TokensUsed(total=0 if used is None else used.total, io=IoUsage(input=split[0], output=split[1]))


def usage_tokens(usage: object) -> TokensUsed | None:
    """The tokens a chat, Responses or Anthropic usage reports, ``None`` when it reports none. Anthropic's
    prompt-cache reads and writes count as input, as its logged usage counts them."""
    fields: Final = as_str_mapping(usage)
    normalized_usage: Final = (
        AnthropicConfig().calculate_usage(usage_object=fields, reasoning_content=None)
        if fields is not None and AnthropicConfig.is_anthropic_usage_object(fields)
        else usage
    )
    total: Final = _count(normalized_usage, "total_tokens") or (
        (_count(normalized_usage, "prompt_tokens") or _count(normalized_usage, "input_tokens"))
        + (_count(normalized_usage, "completion_tokens") or _count(normalized_usage, "output_tokens"))
    )
    split: Final = usage_io_split(usage)
    if split is None:
        return TokensUsed(total=total) if total else None
    return TokensUsed(total=total, io=IoUsage(input=split[0], output=split[1]))


def _count(usage: object, name: str) -> int:
    value: Final = _field(usage, name)
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _field(container: object, name: str) -> object:
    fields: Final = as_str_mapping(container)
    return fields.get(name) if fields is not None else getattr(container, name, None)
