"""Privacy-aware AI provider catalog and SSRF-safe base URL validation."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

ProviderProtocol = Literal["local_demo", "openai_compat", "anthropic", "gemini"]
PrivacyTier = Literal[
    "local",
    "cloud_zdr",
    "cloud_no_train",
    "cloud_paid",
    "cloud_opt_in_warning",
    "custom",
]
CostTier = Literal["free", "free_or_paid", "paid", "custom"]

_RESERVED_PORTS = frozenset({3000, 5173, 8000, 9001})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_FORBIDDEN_CUSTOM_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".arpa", ".home")
_FORBIDDEN_CUSTOM_HOSTS = frozenset({"localhost", "metadata.google.internal", "metadata"})


@dataclass(frozen=True)
class ProviderProfileSpec:
    profile: str
    label: str
    tier: PrivacyTier
    cost: CostTier
    protocol: ProviderProtocol
    requires_api_key: bool
    blocked_by_default: bool
    external_egress: bool
    default_model: str
    default_base_url: str | None
    privacy_disclosure: str


PROVIDER_CATALOG: dict[str, ProviderProfileSpec] = {
    "demo": ProviderProfileSpec(
        profile="demo",
        label="Local Triage (Offline)",
        tier="local",
        cost="free",
        protocol="local_demo",
        requires_api_key=False,
        blocked_by_default=False,
        external_egress=False,
        default_model="local-structured-v1",
        default_base_url=None,
        privacy_disclosure=(
            "Runs 100% locally inside CTFForge with deterministic redacted triage. "
            "Zero network egress."
        ),
    ),
    "ollama": ProviderProfileSpec(
        profile="ollama",
        label="Ollama (Local)",
        tier="local",
        cost="free",
        protocol="openai_compat",
        requires_api_key=False,
        blocked_by_default=False,
        external_egress=False,
        default_model="qwen2.5-coder:7b",
        default_base_url="http://127.0.0.1:11434",
        privacy_disclosure=(
            "Local loopback inference on your workstation (127.0.0.1). Zero cloud egress."
        ),
    ),
    "lm_studio": ProviderProfileSpec(
        profile="lm_studio",
        label="LM Studio (Local)",
        tier="local",
        cost="free",
        protocol="openai_compat",
        requires_api_key=False,
        blocked_by_default=False,
        external_egress=False,
        default_model="local-model",
        default_base_url="http://127.0.0.1:1234",
        privacy_disclosure=(
            "Local loopback inference on your workstation (127.0.0.1). Zero cloud egress."
        ),
    ),
    "openrouter": ProviderProfileSpec(
        profile="openrouter",
        label="OpenRouter (ZDR)",
        tier="cloud_zdr",
        cost="free_or_paid",
        protocol="openai_compat",
        requires_api_key=True,
        blocked_by_default=False,
        external_egress=True,
        default_model="qwen/qwen3-coder:free",
        default_base_url="https://openrouter.ai/api",
        privacy_disclosure=(
            "Forces provider.zdr=true and data_collection=deny so prompts route only to "
            "Zero Data Retention endpoints."
        ),
    ),
    "groq": ProviderProfileSpec(
        profile="groq",
        label="Groq",
        tier="cloud_no_train",
        cost="free_or_paid",
        protocol="openai_compat",
        requires_api_key=True,
        blocked_by_default=False,
        external_egress=True,
        default_model="llama-3.3-70b-versatile",
        default_base_url="https://api.groq.com/openai",
        privacy_disclosure=(
            "No model training on API data by default; verify retention settings in your "
            "Groq console."
        ),
    ),
    "openai": ProviderProfileSpec(
        profile="openai",
        label="OpenAI",
        tier="cloud_paid",
        cost="paid",
        protocol="openai_compat",
        requires_api_key=True,
        blocked_by_default=False,
        external_egress=True,
        default_model="gpt-4o-mini",
        default_base_url="https://api.openai.com",
        privacy_disclosure=(
            "Sends store=false to disable 30-day app-state persistence; OpenAI still retains "
            "separate 30-day abuse-monitoring logs unless Enterprise ZDR is active."
        ),
    ),
    "anthropic": ProviderProfileSpec(
        profile="anthropic",
        label="Anthropic",
        tier="cloud_paid",
        cost="paid",
        protocol="anthropic",
        requires_api_key=True,
        blocked_by_default=False,
        external_egress=True,
        default_model="claude-3-5-haiku-latest",
        default_base_url="https://api.anthropic.com",
        privacy_disclosure=(
            "No model training on Commercial API data; flagged policy inputs may be retained "
            "up to 2 years and safety classification scores up to 7 years."
        ),
    ),
    "gemini": ProviderProfileSpec(
        profile="gemini",
        label="Google Gemini",
        tier="cloud_opt_in_warning",
        cost="free_or_paid",
        protocol="gemini",
        requires_api_key=True,
        blocked_by_default=True,
        external_egress=True,
        default_model="gemini-2.5-flash",
        default_base_url="https://generativelanguage.googleapis.com",
        privacy_disclosure=(
            "WARNING: Gemini Free Tier outside EEA/UK/CH may use prompts for model training "
            "and human review. Blocked by default unless you explicitly acknowledge retention "
            "or use a Paid Tier key."
        ),
    ),
    "deepseek": ProviderProfileSpec(
        profile="deepseek",
        label="DeepSeek",
        tier="cloud_opt_in_warning",
        cost="paid",
        protocol="openai_compat",
        requires_api_key=True,
        blocked_by_default=True,
        external_egress=True,
        default_model="deepseek-chat",
        default_base_url="https://api.deepseek.com",
        privacy_disclosure=(
            "WARNING: DeepSeek privacy terms permit retention and training under PRC "
            "jurisdiction. Blocked by default unless explicitly acknowledged."
        ),
    ),
    "custom": ProviderProfileSpec(
        profile="custom",
        label="Custom OpenAI-Compatible",
        tier="custom",
        cost="custom",
        protocol="openai_compat",
        requires_api_key=False,
        blocked_by_default=False,
        external_egress=True,
        default_model="custom-model",
        default_base_url=None,
        privacy_disclosure=(
            "Custom OpenAI-compatible endpoint (loopback HTTP or public HTTPS only). Verify "
            "the endpoint operator's retention policy before sending redacted summaries."
        ),
    ),
}

CONFIGURABLE_PROFILES: tuple[str, ...] = tuple(
    key for key in PROVIDER_CATALOG if key != "demo"
)


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only if ip is globally routable and not private/loopback/reserved/mapped-local."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_public_ip(ip.ipv4_mapped)
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _is_noncanonical_ipv4(hostname: str) -> bool:
    """Detect decimal, octal, hex, or shorthand IPv4 literals accepted by inet_aton."""
    try:
        ipaddress.IPv4Address(hostname)
        return False
    except ValueError:
        pass
    try:
        socket.inet_aton(hostname)
        return True
    except OSError:
        return False


def resolve_and_validate_public_ip(hostname: str, port: int) -> str:
    """Resolve hostname and verify all returned addresses are globally routable public IPs."""
    clean_host = hostname.strip("[]")
    if _is_noncanonical_ipv4(clean_host):
        raise ValueError("Non-canonical IPv4 literals are forbidden")
    infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("Endpoint hostname did not resolve")
    validated: list[str] = []
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        ip = ipaddress.ip_address(raw_ip)
        if not is_public_ip(ip):
            raise ValueError("Endpoint resolved to a non-public IP address")
        validated.append(raw_ip)
    return validated[0]


def validate_model_name(profile: str, model_name: str) -> str:
    """Validate model identifier safely without path-traversal segments."""
    cleaned = model_name.strip()
    if not (1 <= len(cleaned) <= 128) or not all(
        ch.isalnum() or ch in "._:/-" for ch in cleaned
    ):
        raise ValueError("Invalid model name")
    if ".." in cleaned or "//" in cleaned or "\\" in cleaned:
        raise ValueError("Model name contains forbidden path sequence")
    if cleaned.startswith("/") or cleaned.endswith("/"):
        raise ValueError("Model name cannot start or end with '/'")
    if any(seg in ("", ".", "..") for seg in cleaned.split("/")):
        raise ValueError("Model name contains invalid path segment")
    spec = PROVIDER_CATALOG.get(profile)
    if spec is not None and spec.protocol == "gemini" and "/" in cleaned:
        raise ValueError("Gemini model names cannot contain '/'")
    return cleaned


def validate_provider_base_url(profile: str, raw_url: str | None) -> str:
    """Validate and normalize a provider base URL, preventing SSRF and reserved-port access."""
    spec = PROVIDER_CATALOG.get(profile)
    if spec is None or profile == "demo":
        raise ValueError("Unknown configurable provider profile")

    trimmed = (raw_url or "").strip().rstrip("/")
    if spec.default_base_url and profile not in ("ollama", "lm_studio"):
        if not trimmed:
            return spec.default_base_url
        if trimmed != spec.default_base_url:
            raise ValueError("Fixed cloud provider base URL cannot be overridden")
        return spec.default_base_url

    if not trimmed:
        if spec.default_base_url:
            return spec.default_base_url
        raise ValueError("Custom provider requires an explicit base URL")

    if any(ch.isspace() or ord(ch) < 32 for ch in trimmed):
        raise ValueError("Base URL contains invalid whitespace or control characters")

    parsed = urlsplit(trimmed)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Base URL must not contain userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("Base URL must not contain query parameters or fragments")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Base URL has an invalid port") from exc
    if port is not None and port in _RESERVED_PORTS:
        raise ValueError("Base URL port is reserved")

    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise ValueError("Base URL must include a hostname")

    clean_path = parsed.path.rstrip("/")
    if ".." in clean_path.split("/"):
        raise ValueError("Base URL path is invalid")

    if profile in ("ollama", "lm_studio"):
        if parsed.scheme != "http" or hostname not in _LOOPBACK_HOSTS or port is None:
            raise ValueError("Local provider base URL must use http://127.0.0.1:<port> or localhost")
        if clean_path not in ("", "/api", "/v1"):
            raise ValueError("Local provider base URL path must be empty, /api, or /v1")
        host_fmt = f"[{hostname}]" if ":" in hostname else hostname
        return f"http://{host_fmt}:{port}{clean_path}"

    # profile == "custom"
    if parsed.scheme == "http":
        if hostname not in _LOOPBACK_HOSTS or port is None:
            raise ValueError("HTTP custom endpoints are restricted to explicit loopback ports")
        if clean_path not in ("", "/api", "/v1"):
            raise ValueError("Custom HTTP base URL path must be empty, /api, or /v1")
        host_fmt = f"[{hostname}]" if ":" in hostname else hostname
        return f"http://{host_fmt}:{port}{clean_path}"

    if parsed.scheme != "https":
        raise ValueError("External custom endpoints must use HTTPS")
    if hostname in _FORBIDDEN_CUSTOM_HOSTS or hostname.endswith(_FORBIDDEN_CUSTOM_HOST_SUFFIXES):
        raise ValueError("Custom HTTPS base URL cannot target internal/local hostnames")

    if _is_noncanonical_ipv4(hostname):
        raise ValueError("Custom HTTPS base URL cannot use non-canonical IPv4 notation")

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        ip = None

    if ip is not None and not is_public_ip(ip):
        raise ValueError("Custom HTTPS base URL cannot target non-public IP addresses")

    netloc = parsed.netloc.lower()
    return f"https://{netloc}{clean_path}"


def compute_effective_external_egress(profile: str, normalized_base_url: str | None) -> bool:
    """Return True when effective dispatch routes beyond local process or loopback."""
    if profile in ("demo", "ollama", "lm_studio"):
        return False
    if profile == "custom" and normalized_base_url and normalized_base_url.startswith("http://"):
        return False
    return True


def build_provider_dispatch_url(
    profile: str,
    normalized_base_url: str | None,
    validated_model_name: str,
) -> str:
    """Build the exact canonical dispatch URL bound in consent preview and execution."""
    if profile == "demo":
        return "local://ctfforge-demo"
    spec = PROVIDER_CATALOG.get(profile)
    if spec is None or not normalized_base_url:
        raise ValueError("Invalid provider destination")
    if spec.protocol == "gemini":
        return f"{normalized_base_url}/v1beta/models/{validated_model_name}:generateContent"
    if spec.protocol == "anthropic":
        return f"{normalized_base_url}/v1/messages"
    suffix = "/chat/completions" if normalized_base_url.endswith("/v1") else "/v1/chat/completions"
    return f"{normalized_base_url}{suffix}"
