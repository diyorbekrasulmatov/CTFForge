import json

import httpx
import pytest

from app.services.assistant_provider import ProviderError, propose, provider_ids


CONTEXT = b'{"has_files":true,"has_findings":false,"mode":"explain"}'


@pytest.mark.parametrize(
    ("files", "findings", "expected"),
    [(False, False, "review_headers"), (True, False, "review_metadata"), (False, True, "review_notes")],
)
def test_demo_stays_local(files, findings, expected):
    def unexpected(request):
        pytest.fail("Demo contacted transport")

    payload = json.dumps({"mode": "assist", "has_files": files, "has_findings": findings}).encode()
    assert propose("demo", payload, transport=httpx.MockTransport(unexpected)) == expected


@pytest.mark.parametrize("provider", provider_ids[1:])
def test_mock_profile_receives_only_disclosed_context(provider):
    calls = []
    def reply(request):
        calls.append(request)
        body = json.loads(request.content)
        if provider == "gemini":
            assert body == {"contents": [{"parts": [{"text": CONTEXT.decode()}]}]}
            return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": "review_notes"}]}}]})
        assert body == {"model": "demo", "messages": [{"role": "user", "content": CONTEXT.decode()}]}
        return httpx.Response(200, json={"choices": [{"message": {"content": "review_notes"}}]})

    assert propose(provider, CONTEXT, transport=httpx.MockTransport(reply)) == "review_notes"
    assert len(calls) == 1
    assert calls[0].url.host.endswith(".invalid")
    assert "authorization" not in calls[0].headers


@pytest.mark.parametrize("payload", [
    b"[]", b"{", b" " * 257, CONTEXT.replace(b"true", b"1"),
    CONTEXT.replace(b"explain", b"arbitrary"),
    CONTEXT.replace(b'"mode":', b'"mode":"arbitrary","mode":'),
    CONTEXT.replace(b'"mode":', b'"extra":"private marker","mode":'),
    CONTEXT.replace(b'"has_files":true,', b''),
])
def test_rejects_invalid_context_before_transport(payload):
    def unexpected(request):
        pytest.fail("Invalid context contacted transport")
    with pytest.raises(ProviderError, match="^Assistant recommendation unavailable$"):
        propose("openai", payload, transport=httpx.MockTransport(unexpected))


@pytest.mark.parametrize("provider", ["openai", "unrecognized"])
def test_no_implicit_http(provider):
    with pytest.raises(ProviderError):
        propose(provider, CONTEXT)


@pytest.mark.parametrize("response", [
    httpx.Response(301, headers={"location": "https://other.invalid"}),
    httpx.Response(401, text="private marker"),
    httpx.Response(200, json={"choices": [{"message": {"content": "private marker"}}]}),
    httpx.Response(200, json={"choices": []}),
    httpx.Response(200, text="x" * 4097),
    httpx.Response(200, stream=httpx.ByteStream(b"x" * 4097)),
    httpx.Response(200, content=b"\xff"),
])
def test_errors_are_bounded_and_generic(response):
    calls = []
    def reply(request):
        calls.append(request)
        return response
    with pytest.raises(ProviderError, match="^Assistant recommendation unavailable$") as error:
        propose("openai", CONTEXT, transport=httpx.MockTransport(reply))
    assert error.value.__context__ is None
    assert len(calls) == 1


def test_transport_error_is_sanitized():
    def fail(request):
        raise RuntimeError("private marker")
    with pytest.raises(ProviderError, match="^Assistant recommendation unavailable$") as error:
        propose("gemini", CONTEXT, transport=httpx.MockTransport(fail))
    assert error.value.__context__ is None


def test_oversize_stream_stops_before_next_chunk_and_closes():
    class LargeReply(httpx.SyncByteStream):
        closed = False

        def __iter__(self):
            yield b" " * 4000
            yield b" " * 97
            pytest.fail("Consumed more than the response limit")

        def close(self):
            self.closed = True

    stream = LargeReply()
    transport = httpx.MockTransport(lambda _: httpx.Response(200, stream=stream))
    with pytest.raises(ProviderError):
        propose("openai", CONTEXT, transport=transport)
    assert stream.closed


def test_requires_exact_mock_transport():
    class OtherTransport(httpx.BaseTransport):
        def handle_request(self, request):
            pytest.fail("Unexpected transport called")

    with pytest.raises(ProviderError):
        propose("openai", CONTEXT, transport=OtherTransport())
