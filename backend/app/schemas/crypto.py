"""Pydantic v2 request schemas for Phase 6a Crypto Lab endpoints."""

from __future__ import annotations

import uuid
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

_MAX_CRYPTO_INPUT = 65_536
_MAX_RECIPE_INPUT = 131_072
_MAX_AUTOSOLVE_INPUT = 8_192
_MAX_CLASSICAL_PARAM_KEYS = 16
_MAX_CLASSICAL_PARAM_STR_LEN = 4_096


class CryptoRecipeStep(BaseModel):
    op: str = Field(min_length=1, max_length=64)
    params: dict[str, str | int | float | bool] = Field(default_factory=dict)

    @field_validator("params")
    @classmethod
    def _validate_step_params(
        cls, value: dict[str, str | int | float | bool]
    ) -> dict[str, str | int | float | bool]:
        if len(value) > 8:
            raise ValueError("Step params exceeds 8 keys")
        for k, v in value.items():
            if len(k) > 48:
                raise ValueError("Step param key exceeds 48 characters")
            if isinstance(v, str) and len(v) > 512:
                raise ValueError("Step param string value exceeds 512 characters")
        return value


class CryptoRecipeRequest(BaseModel):
    text: str = Field(min_length=1, max_length=_MAX_RECIPE_INPUT)
    steps: list[str | CryptoRecipeStep] = Field(min_length=1, max_length=12)
    challenge_id: uuid.UUID | None = None


class SavedRecipeCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)
    steps: list[CryptoRecipeStep] = Field(min_length=1, max_length=12)
    tags: list[str] = Field(default_factory=list, max_length=10)


class SavedRecipeResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    steps: list[CryptoRecipeStep]
    tags: list[str]
    created_by: uuid.UUID | None
    created_at: str


class RecipeImportRequest(BaseModel):
    raw_payload: str = Field(min_length=1, max_length=524_288)
    format: Literal["auto", "cyberchef_url", "cyberchef_json", "workbench_json"] = "auto"
    save: bool = False


class CryptoFrequencyRequest(BaseModel):
    text: str = Field(min_length=1, max_length=_MAX_CRYPTO_INPUT)


class CryptoClassicalRequest(BaseModel):
    cipher: str = Field(min_length=1, max_length=32)
    mode: str = Field(default="decrypt", max_length=32)
    text: str = Field(min_length=1, max_length=_MAX_CRYPTO_INPUT)
    params: dict[str, Any] = Field(default_factory=dict)
    challenge_id: uuid.UUID | None = None

    @field_validator("params")
    @classmethod
    def _validate_classical_params(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > _MAX_CLASSICAL_PARAM_KEYS:
            raise ValueError(f"params exceeds maximum of {_MAX_CLASSICAL_PARAM_KEYS} keys")
        for k, v in value.items():
            if not isinstance(k, str) or len(k) > 64:
                raise ValueError("params keys must be strings <= 64 characters")
            if isinstance(v, str) and len(v) > _MAX_CLASSICAL_PARAM_STR_LEN:
                raise ValueError(
                    f"params['{k}'] exceeds maximum length of {_MAX_CLASSICAL_PARAM_STR_LEN} characters"
                )
            if isinstance(v, (dict, list)):
                raise ValueError(f"params['{k}'] must be a scalar value")
        return value


class CryptoXorRequest(BaseModel):
    mode: str = Field(default="single_byte_bruteforce", max_length=32)
    input_data: str = Field(min_length=1, max_length=_MAX_CRYPTO_INPUT)
    input_format: str = Field(default="hex", max_length=16)
    key: str = Field(default="", max_length=4096)
    key_format: str = Field(default="utf8", max_length=16)
    crib: str = Field(default="", max_length=256)
    second_ciphertext: str = Field(default="", max_length=_MAX_CRYPTO_INPUT)
    challenge_id: uuid.UUID | None = None


class CryptoSymmetricRequest(BaseModel):
    algorithm: str = Field(default="aes", max_length=16)
    mode: str = Field(default="cbc", max_length=16)
    operation: str = Field(default="decrypt", max_length=24)
    input_data: str = Field(min_length=1, max_length=_MAX_CRYPTO_INPUT)
    input_format: str = Field(default="hex", max_length=16)
    key: str = Field(default="", max_length=4096)
    key_format: str = Field(default="hex", max_length=16)
    iv_or_nonce: str = Field(default="", max_length=512)
    iv_format: str = Field(default="hex", max_length=16)
    aad: str = Field(default="", max_length=4096)
    tag: str = Field(default="", max_length=128)
    padding: str = Field(default="pkcs7", max_length=16)
    challenge_id: uuid.UUID | None = None


class CryptoRsaRequest(BaseModel):
    attack: str = Field(default="inspect_or_decrypt", max_length=32)
    n: str | int | None = None
    e: str | int | None = "65537"
    c: str | int | None = None
    d: str | int | None = None
    p: str | int | None = None
    q: str | int | None = None
    m: str | int | None = None
    e2: str | int | None = None
    c2: str | int | None = None
    broadcast_pairs: list[dict[str, str | int]] = Field(default_factory=list, max_length=17)
    challenge_id: uuid.UUID | None = None


class CryptoPaddingOracleRequest(BaseModel):
    plaintext: str | None = Field(default=None, max_length=512)
    input_format: str = Field(default="utf8", max_length=16)
    ciphertext_hex: str | None = Field(default=None, max_length=512)
    iv_hex: str | None = Field(default=None, max_length=64)
    key_hex: str | None = Field(default=None, max_length=128)
    challenge_id: uuid.UUID | None = None


class CryptoHashRequest(BaseModel):
    text: str = Field(min_length=1, max_length=_MAX_CRYPTO_INPUT)
    mode: Literal["identify", "compute", "both"] = "both"


class CryptoAutoSolveRequest(BaseModel):
    text: str = Field(min_length=1, max_length=_MAX_AUTOSOLVE_INPUT)
    challenge_id: uuid.UUID | None = None
    max_depth: int = Field(default=4, ge=1, le=5)
