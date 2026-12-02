import asyncio
import datetime
import json
from collections.abc import AsyncIterator, Iterator
from types import MappingProxyType
from typing import Final

import httpx
import pytest
from openai import AsyncOpenAI

from litellm.litellm_core_utils.audio_utils.transcription_streaming import (
    LoggingAsyncTranscriptionStream,
    litellm_exception_mapper,
    wrap_transcription_stream,
)
from litellm.litellm_core_utils.litellm_logging import Logging
from litellm.llms.openai.responses.transformation import OpenAIResponsesAPIConfig
from litellm.responses.streaming_iterator import ResponsesAPIStreamingIterator
from litellm.router_config import build_router_config
from litellm.router_python_host import python_host
from litellm.router_rust.core import RustCore
from litellm.router_rust.invoke.streaming import (
    _RECORDINGS,
    FallbackResponsesStreamWrapper,
    StreamAttempt,
    open_attempt_stream,
    wrap_anthropic_stream,
)

_STARTED_AT: Final = datetime.datetime(2026, 1, 1)
_RESPONSES_MODEL: Final = "gpt-5.4-nano"


@pytest.fixture
def stream_attempt() -> Iterator[StreamAttempt]:
    core: Final = RustCore.build(build_router_config(MappingProxyType({"model_list": []})), python_host)
    yield StreamAttempt(
        core=core,
        op="anthropic_messages",
        request=MappingProxyType({"model": "claude"}),
        kwargs=MappingProxyType({"stream": True}),
        group="claude",
        order=None,
        depth=0,
        level=0,
        deployment_id=None,
        attempted_retries=0,
    )
    core.retire()


@pytest.mark.asyncio
async def test_a_deeply_nested_line_with_a_usage_key_does_not_end_the_messages_stream(stream_attempt: StreamAttempt):
    frames: Final = (
        b'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":7}}}\n\n',
        b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,'
        b'"delta":{"type":"text_delta","text":"hi"}}\n\n',
        b'event: message_delta\ndata: {"type":"message_delta","usage":' + b"[" * 100_000 + b"]" * 100_000 + b"}\n\n",
        b'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},'
        b'"usage":{"output_tokens":5}}\n\n',
        b'event: message_stop\ndata: {"type":"message_stop"}\n\n',
    )

    async def upstream() -> AsyncIterator[bytes]:
        for frame in frames:
            yield frame

    relayed: Final = b"".join([chunk async for chunk in wrap_anthropic_stream(stream_attempt, upstream())])

    assert relayed == b"".join(frames)


def _logging_obj(model: str, call_type: str, call_id: str) -> Logging:
    return Logging(
        model=model,
        messages=[],
        stream=True,
        call_type=call_type,
        start_time=_STARTED_AT,
        litellm_call_id=call_id,
        function_id=call_id,
    )


def _capture_settlements(
    attempt: StreamAttempt, monkeypatch: pytest.MonkeyPatch
) -> asyncio.Queue[tuple[object, tuple[int, int] | None]]:
    settlements: Final = asyncio.Queue[tuple[object, tuple[int, int] | None]]()

    async def settle_io(reservation: object, used: tuple[int, int] | None) -> None:
        await settlements.put((reservation, used))

    monkeypatch.setattr(attempt.core, "settle_io", settle_io)
    return settlements


async def _await_recordings_since(existing: frozenset[asyncio.Task[None]]) -> None:
    recordings: Final = tuple(_RECORDINGS.difference(existing))
    if recordings:
        _ = await asyncio.gather(*recordings)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("usage", "duration", "expected"),
    [
        pytest.param(
            {"type": "tokens", "input_tokens": 7, "output_tokens": 3, "total_tokens": 10},
            None,
            (7, 3),
            id="token-usage",
        ),
        pytest.param(None, 1.5, None, id="duration-only"),
        pytest.param(None, None, None, id="no-usage"),
    ],
)
async def test_a_transcription_stream_settles_terminal_tokens(
    stream_attempt: StreamAttempt,
    monkeypatch: pytest.MonkeyPatch,
    usage: dict[str, object] | None,
    duration: float | None,
    expected: tuple[int, int] | None,
) -> None:
    terminal_event: Final = {
        "type": "transcript.text.done",
        "text": "finished",
        **({} if usage is None else {"usage": usage}),
    }
    body: Final = f"data: {json.dumps(terminal_event)}\n\ndata: [DONE]\n\n".encode()
    client: Final = AsyncOpenAI(
        api_key="sk-test",
        base_url="https://upstream.example/v1",
        http_client=httpx.AsyncClient(
            transport=httpx.MockTransport(
                lambda _request: httpx.Response(
                    200, headers={"content-type": "text/event-stream"}, content=body
                )
            )
        ),
    )
    upstream: Final = await client.audio.transcriptions.create(
        model="gpt-transcribe", file=("sample.wav", b"audio"), stream=True
    )
    if duration is not None:
        setattr(upstream, "_litellm_audio_duration", duration)
    logged: Final = wrap_transcription_stream(
        upstream,
        _logging_obj("gpt-transcribe", "atranscription", "transcription-stream"),
        _STARTED_AT,
        litellm_exception_mapper({}),
    )
    stream_attempt.op = "atranscription"
    stream_attempt.io_reservation = "transcription-reservation"
    settlements: Final = _capture_settlements(stream_attempt, monkeypatch)
    existing: Final = frozenset(_RECORDINGS)
    reported: Final = await open_attempt_stream(stream_attempt, logged)
    assert isinstance(reported, LoggingAsyncTranscriptionStream)

    try:
        async for event in reported:
            assert event.type == "transcript.text.done"
        with pytest.raises(StopAsyncIteration):
            _ = await anext(reported)
        await _await_recordings_since(existing)
    finally:
        await client.close()

    assert settlements.get_nowait() == ("transcription-reservation", expected)
    assert settlements.empty()


def _responses_body() -> bytes:
    response: Final = {
        "id": "resp-stream-settlement",
        "object": "response",
        "created_at": 1,
        "model": _RESPONSES_MODEL,
        "output": [],
        "parallel_tool_calls": True,
        "tool_choice": "auto",
        "tools": [],
        "metadata": {},
        "temperature": 1.0,
        "top_p": 1.0,
    }
    events: Final = (
        {
            "type": "response.created",
            "sequence_number": 0,
            "response": {**response, "status": "in_progress"},
        },
        {
            "type": "response.output_text.delta",
            "sequence_number": 1,
            "item_id": "msg-stream-settlement",
            "output_index": 0,
            "content_index": 0,
            "delta": "hello",
        },
        {
            "type": "response.completed",
            "sequence_number": 2,
            "response": {
                **response,
                "status": "completed",
                "usage": {"input_tokens": 7, "output_tokens": 3, "total_tokens": 10},
            },
        },
    )
    return b"".join(f"data: {json.dumps(event)}\n\n".encode() for event in events)


def _responses_source(call_id: str, body: bytes) -> ResponsesAPIStreamingIterator:
    logging_obj: Final = _logging_obj(_RESPONSES_MODEL, "aresponses", call_id)
    logging_obj.model_call_details["litellm_params"] = {"aresponses": True}
    return ResponsesAPIStreamingIterator(
        response=httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body),
        model=_RESPONSES_MODEL,
        responses_api_provider_config=OpenAIResponsesAPIConfig(),
        logging_obj=logging_obj,
        request_data={"model": _RESPONSES_MODEL, "input": "hello", "stream": True},
        custom_llm_provider="openai",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("branch", "expected_drain"),
    [
        pytest.param("primary", True, id="terminal-usage-drain"),
        pytest.param("partial", False, id="partial-primary-is-not-drained"),
        pytest.param("fallback", False, id="fallback-billing-source-is-not-drained"),
    ],
)
async def test_a_responses_disconnect_drain_settles_once_or_skips_partial_and_fallback(
    stream_attempt: StreamAttempt,
    monkeypatch: pytest.MonkeyPatch,
    branch: str,
    expected_drain: bool,
) -> None:
    stream_attempt.op = "aresponses"
    stream_attempt.request = MappingProxyType({"model": _RESPONSES_MODEL, "stream": True})
    stream_attempt.kwargs = MappingProxyType({"stream": True})
    stream_attempt.io_reservation = "responses-reservation"
    settlements: Final = _capture_settlements(stream_attempt, monkeypatch)
    source: Final = _responses_source("primary-responses-stream", _responses_body())
    reported: Final = await open_attempt_stream(stream_attempt, source)
    assert isinstance(reported, FallbackResponsesStreamWrapper)
    reported.outlive_consumer_until_settled()

    if branch == "partial":
        assert (await anext(source)).type == "response.created"
        assert (await anext(source)).type == "response.output_text.delta"
        reported.hold_primary_partial()
    elif branch == "fallback":
        _ = reported.adopt_fallback_headers(_responses_source("fallback-responses-stream", b""))

    existing: Final = frozenset(_RECORDINGS)
    drained: Final = await reported.settle_after_consumer_left(drain=True)
    await _await_recordings_since(existing)
    assert drained is expected_drain

    if expected_drain:
        assert source.completed_response is not None
        assert settlements.get_nowait() == ("responses-reservation", (7, 3))
        existing_before_repeat: Final = frozenset(_RECORDINGS)
        assert await reported.settle_after_consumer_left(drain=True) is True
        await _await_recordings_since(existing_before_repeat)
        assert settlements.empty()
    else:
        assert source.completed_response is None
        assert settlements.empty()
