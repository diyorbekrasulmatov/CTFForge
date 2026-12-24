"""R12.2 image metadata confidentiality, exercised with synthetic labels only."""

from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace

import pytest
from PIL import GifImagePlugin, Image, PngImagePlugin

from engines.file_analyzer.analyzer import _sanitize_pillow_info_dict, extract_metadata, sanitize_exiftool_stdout
from engines.flags import compile_safe_flag_regex, extract_custom_literal_prefixes
from engines.forensics.image_stego import run_image_forensics
from engines.forensics.triage import extract_safe_image_metadata, inspect_forensics_overview

_RULE = r"ImageLabel[0-9]{6}"
_COMPILED = compile_safe_flag_regex(_RULE)


def _label(index: int = 1) -> str:
    return "ImageLabel" + str(index).zfill(6)


def _image(tmp_path: Path, kind: str, payload: bytes) -> Path:
    image = Image.new("RGB", (2, 2))
    if kind == "gif":
        path = tmp_path / "fixture.gif"
        image.save(path, comment=payload)
    else:
        path = tmp_path / "fixture.png"
        fields = PngImagePlugin.PngInfo()
        if kind in ("tEXt", "zTXt"):
            fields.add_text("Comment", payload, zip=kind == "zTXt")
        else:
            fields.add_itxt("Comment", payload, lang="en", tkey="Caption", zip=kind == "compressed_iTXt")
        image.save(path, pnginfo=fields)
    return path


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
@pytest.mark.parametrize("kind", ["gif", "tEXt", "zTXt", "iTXt", "compressed_iTXt"])
@pytest.mark.parametrize("surface", ["analyzer", "overview", "preview"])
def test_encoded_label_hidden_and_collected(
    tmp_path: Path, encoding: str, kind: str, surface: str
) -> None:
    payload = b"note " + _label().encode(encoding) + b" end"
    path = _image(tmp_path, kind, payload)
    if surface == "analyzer":
        result = extract_metadata(path, path.suffix[1:], None, False, flag_regex=_RULE)
        candidates = result.pop("_flag_candidates")
        value = result["pillow"]["info"]["comment" if kind == "gif" else "Comment"]
    elif surface == "overview":
        result, candidates = inspect_forensics_overview(path, path.name, flag_regex=_RULE, run_exiftool=False)
        value = result["metadata"]["pillow"]["info"]["comment" if kind == "gif" else "Comment"]
    elif kind == "gif":
        result, candidates = run_image_forensics(path, mode="gif_frames", flag_regex=_RULE)
        value = result["frames"][0]["comment"]
    else:
        result, candidates = run_image_forensics(path, mode="png_chunks", flag_regex=_RULE)
        value = next(chunk["text_value"] for chunk in result["chunks"] if "text_value" in chunk)

    assert _label() not in value.replace("\0", "")
    assert value.startswith("note ") and value.endswith(" end")
    assert candidates == [_label()]


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_encoded_pillow_keys_and_nested_values(encoding: str) -> None:
    labels = [_label(i).encode(encoding) for i in range(1, 6)]
    captured: list[str] = []
    info, truncated, _, _ = _sanitize_pillow_info_dict(
        {
            labels[0]: "caption",
            "Description": [{labels[1].decode("latin-1"): labels[2]}, labels[3].decode("latin-1")],
            "Comment": labels[4],
        },
        resolved_custom=_COMPILED,
        custom_literal_prefixes=extract_custom_literal_prefixes(_RULE),
        collect_flags_fn=captured.append,
        suspicious_norm_keys=set(),
        verified_safe_custom_keys=set(),
    )
    assert not truncated
    assert "ImageLabel" not in json.dumps(info).replace("\\\\u0000", "").replace("\\u0000", "")
    assert {_label(i) for i in range(1, 6)}.issubset(captured)


@pytest.mark.parametrize("kind", ["gif", "tEXt", "zTXt", "iTXt", "compressed_iTXt"])
def test_oversized_binary_fields_withhold_partial_lines_and_keep_early_hits(
    tmp_path: Path, kind: str
) -> None:
    payload = _label().encode("utf-16-le") + b"\n" + b"x" * 65_490 + _label(2).encode("utf-16-be")
    path = _image(tmp_path, kind, payload)
    analyzer = extract_metadata(path, path.suffix[1:], None, False, flag_regex=_RULE)
    key = "comment" if kind == "gif" else "Comment"
    assert "omitted" in analyzer["pillow"]["info"][key]
    assert analyzer["_flag_candidates"] == [_label()]
    mode = "gif_frames" if kind == "gif" else "png_chunks"
    report, hits = run_image_forensics(path, mode=mode, flag_regex=_RULE)
    if kind == "gif":
        value = report["frames"][0]["comment"]
    else:
        entry = next(chunk for chunk in report["chunks"] if "text_value" in chunk)
        assert entry["text_truncated"]
        value = entry["text_value"]
    assert "omitted" in value
    assert hits == [_label()]


def test_jpeg_unicode_comment_and_preview_boundary(tmp_path: Path) -> None:
    path = tmp_path / "fixture.jpg"
    prefix = "Résumé " + "x" * 285
    Image.new("RGB", (2, 2)).save(
        path, comment=prefix.encode() + _label().encode("utf-16-be") + b" end"
    )
    result = extract_metadata(path, "jpeg", None, False, flag_regex=_RULE)
    value = result["pillow"]["info"]["comment"]
    assert len(value) <= 300 and value.startswith(prefix)
    assert "Im" not in value.replace("\0", "")
    assert result["_flag_candidates"] == [_label()]


@pytest.mark.parametrize("complete", [False, True])
def test_post_idat_ztxt_and_incomplete_deflate(tmp_path: Path, complete: bool) -> None:
    path = tmp_path / "late.png"
    Image.new("RGB", (2, 2)).save(path)
    png = path.read_bytes()
    stream = zlib.compress(b"a" * 4083 + _label().encode("utf-16-le"))
    chunk = b"zTXtComment\0\0" + (stream if complete else stream[:-2])
    path.write_bytes(
        png[:-12] + struct.pack(">I", len(chunk) - 4) + chunk + struct.pack(">I", zlib.crc32(chunk)) + png[-12:]
    )
    result, hits = run_image_forensics(path, mode="png_chunks", flag_regex=_RULE)
    entry = result["chunks"][-2]
    assert entry["text_truncated"]
    assert hits == [_label()]
    assert "Im" not in entry["text_value"].replace("\0", "")
    if complete:
        assert entry["text_value"].startswith("a" * 4083)
    else:
        assert "omitted" in entry["text_value"]


def test_candidate_limit_does_not_stop_redaction(tmp_path: Path) -> None:
    path = tmp_path / "entries.png"
    fields = PngImagePlugin.PngInfo()
    for index in range(60):
        fields.add_text(f"Note{index}", _label(index).encode("utf-16-le"))
    Image.new("RGB", (2, 2)).save(path, pnginfo=fields)
    analyzer = extract_metadata(path, "png", None, False, flag_regex=_RULE)
    overview, overview_hits = inspect_forensics_overview(path, path.name, flag_regex=_RULE, run_exiftool=False)
    chunks, preview_hits = run_image_forensics(path, mode="png_chunks", flag_regex=_RULE)
    for report, hits in ((analyzer, analyzer.pop("_flag_candidates")), (overview, overview_hits), (chunks, preview_hits)):
        assert len(hits) == 50
        assert "ImageLabel" not in json.dumps(report).replace("\\u0000", "")


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_decoded_tool_metadata_is_scrubbed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, encoding: str) -> None:
    path = _image(tmp_path, "tEXt", b"ordinary")
    text = _label().encode(encoding).decode("latin-1")
    raw_json = json.dumps([{"Comment": text, text: "caption"}])

    def mock_tool(*, tool_id: str, **kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(status="succeeded", stdout=raw_json if tool_id == "exiftool" else text, stderr="")

    monkeypatch.setattr("engines.file_analyzer.analyzer.run_tool_job", mock_tool)
    monkeypatch.setattr("engines.forensics.triage.run_tool_job", mock_tool)
    monkeypatch.setattr("engines.forensics.triage.get_offline_tool", lambda _: SimpleNamespace(resolve_binary=lambda: True))
    analyzer = extract_metadata(path, "png", tmp_path, True, flag_regex=_RULE)
    overview, hits = inspect_forensics_overview(path, path.name, flag_regex=_RULE, workdir_base=tmp_path)
    assert analyzer.pop("_flag_candidates") == hits == [_label()]
    assert analyzer["exiftool"] and analyzer["binwalk_summary"] and overview["metadata"]["exiftool"]
    standalone = sanitize_exiftool_stdout(raw_json, json_output=True, compiled_custom=_COMPILED)
    table = sanitize_exiftool_stdout("[PNG] Comment : " + text + "\n", json_output=False, compiled_custom=_COMPILED)
    for rendered in (json.dumps(analyzer), json.dumps(overview), standalone, table):
        assert _label() not in rendered.replace("\\u0000", "").replace("\0", "")


@pytest.mark.parametrize("count", [2, 32, 45])
def test_gif_metadata_counts_only_bounded_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int
) -> None:
    path = tmp_path / "frames.gif"
    frames = [Image.new("RGB", (2, 2), (5 * i, 10, 20)) for i in range(count)]
    frames[0].save(path, save_all=True, append_images=frames[1:])

    def forbidden(*args: object) -> None:
        pytest.fail("Metadata must not enumerate the full animation or load frame pixels")

    monkeypatch.setattr(GifImagePlugin.GifImageFile, "n_frames", property(forbidden))
    monkeypatch.setattr(GifImagePlugin.GifImageFile, "load", forbidden)
    result = extract_metadata(path, "gif", None, False)
    triage, warning, *_ = extract_safe_image_metadata(path, compiled_custom=None, custom_literal_prefixes=())
    assert triage is not None
    for header in (result["pillow"], triage):
        assert header["frames"] == min(count, 33)
        assert bool(header.get("frames_is_lower_bound")) == (count > 32)
    assert bool(warning) == bool(result["pillow_warning"]) == (count > 32)
