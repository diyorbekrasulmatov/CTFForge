"""Clean-room offline PCAP & PCAPNG packet, conversation, DNS/HTTP/TLS, and stream inspector."""

from __future__ import annotations

import ipaddress
import re
import struct
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from engines.forensics.redaction import (
    format_hex_lines,
    redact_flags_in_bytes,
    redact_forensics_text,
)
from engines.flags import (
    compile_safe_flag_regex,
    extract_flag_candidates,
    redact_flags_in_structure,
)

MAX_PCAP_FILE_BYTES = 25 * 1024 * 1024  # 25 MiB
MAX_PACKETS_SCANNED = 10_000
MAX_PACKET_SNAPLEN = 65_536
MAX_STREAMS = 256
MAX_STREAM_BYTES = 65_536
MAX_TOTAL_REASSEMBLED_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_PROTOCOL_ITEMS = 100

_HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
)

_DNS_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}


MAX_TCP_SEGMENTS_PER_DIRECTION = 512
_TCP_GAP_MARKER = b"\n[tcp sequence gap]\n"
_TCP_FLAG_SYN = 0x02


class UnsupportedPcapFormatError(ValueError):
    """Raised when a capture file is neither classic libpcap nor PCAPNG."""


@dataclass
class _TcpSegment:
    rel: int  # signed, wrap-aware offset relative to the first-seen segment of this direction
    data: bytes
    cut: bool  # payload known to be incomplete (snaplen cut, first IP fragment, or per-stream cap)
    arrival: int


@dataclass
class _FlowRecord:
    stream_index: int
    proto: str
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    packet_count: int = 0
    total_payload_bytes: int = 0
    c2s_bytes: bytearray = field(default_factory=bytearray)  # UDP datagram arrival-order buffer
    s2c_bytes: bytearray = field(default_factory=bytearray)
    c2s_udp_cuts: list[int] = field(default_factory=list)
    s2c_udp_cuts: list[int] = field(default_factory=list)
    c2s_truncated: bool = False
    s2c_truncated: bool = False
    c2s_segs: list[_TcpSegment] = field(default_factory=list)  # TCP sequence-ordered assembly input
    s2c_segs: list[_TcpSegment] = field(default_factory=list)
    c2s_base: int | None = None
    s2c_base: int | None = None
    c2s_syn_seen: bool = False
    s2c_syn_seen: bool = False
    c2s_stored: int = 0
    s2c_stored: int = 0

    def note_tcp_syn(self, is_c2s: bool, seq: int) -> None:
        """Record a SYN's initial data sequence number (ISN + 1) so post-SYN packet loss is detected."""
        isn_next = (seq + 1) & 0xFFFFFFFF
        if is_c2s:
            self.c2s_syn_seen = True
            if self.c2s_base is None:
                self.c2s_base = isn_next
        else:
            self.s2c_syn_seen = True
            if self.s2c_base is None:
                self.s2c_base = isn_next

    def add_tcp_segment(
        self,
        is_c2s: bool,
        seq: int,
        tcp_flags: int,
        payload: bytes,
        *,
        cut: bool,
        arrival: int,
        budget: int,
    ) -> int:
        """Record one TCP payload segment (bounded); returns the number of payload bytes stored."""
        segs = self.c2s_segs if is_c2s else self.s2c_segs
        stored = self.c2s_stored if is_c2s else self.s2c_stored
        data_seq = (seq + 1) & 0xFFFFFFFF if (tcp_flags & _TCP_FLAG_SYN) else seq
        base = self.c2s_base if is_c2s else self.s2c_base
        if base is None:
            base = data_seq
            if is_c2s:
                self.c2s_base = base
            else:
                self.s2c_base = base
        rel = (data_seq - base) & 0xFFFFFFFF
        if rel >= 0x80000000:
            rel -= 0x100000000

        room = min(MAX_STREAM_BYTES - stored, budget)
        if len(segs) >= MAX_TCP_SEGMENTS_PER_DIRECTION or room <= 0:
            self._mark_truncated(is_c2s)
            return 0
        take = payload[:room]
        if len(take) < len(payload):
            cut = True
            self._mark_truncated(is_c2s)
        segs.append(_TcpSegment(rel=rel, data=bytes(take), cut=cut, arrival=arrival))
        if is_c2s:
            self.c2s_stored += len(take)
        else:
            self.s2c_stored += len(take)
        return len(take)

    def _mark_truncated(self, is_c2s: bool) -> None:
        if is_c2s:
            self.c2s_truncated = True
        else:
            self.s2c_truncated = True


def _scrub_orphaned_gap_suffix(redacted_chunk: bytes) -> bytes:
    """Scrub any potential orphaned flag tail immediately following a TCP sequence gap or conflict.

    Runs strictly AFTER ``redact_flags_in_bytes`` so complete flags starting after a gap have already
    been detected, vaulted, and replaced with ``*``.
    """
    if not redacted_chunk:
        return redacted_chunk
    # A gap destroys UTF-16 alignment. A single CR/LF/brace byte
    # inside a code unit is not evidence of an actual token boundary.
    if b"\x00" in redacted_chunk:
        return b"*" * len(redacted_chunk)
    # Horizontal whitespace is legal inside a default body. Without the
    # missing prefix the whole first line can be a suffix, even if the
    # closing brace was lost in a second gap. Keep subsequent lines intact.
    boundary = re.search(rb"}\x00?|[\r\n]", redacted_chunk)
    if boundary is None:
        return b"*" * len(redacted_chunk)
    stop = boundary.end() if boundary[0].startswith(b"}") else boundary.start()
    return b"*" * stop + redacted_chunk[stop:]


def _assemble_tcp_direction(
    segs: list[_TcpSegment],
    *,
    syn_seen: bool = False,
) -> tuple[list[tuple[bytes, bool]], bool, int, bool]:
    """Deterministically order/deduplicate one direction of TCP payload segments by sequence number.

    Returns ``(chunks, has_gap, overlap_conflicts, tail_open)`` where each chunk is a contiguous byte run
    paired with a flag saying whether a sequence gap / ambiguity precedes it. Bytes are never fabricated across
    a gap: missing ranges, ambiguous (conflicting) overlaps, and segments known to be cut all split the stream.
    Retransmitted/overlapping bytes with identical content are deduplicated (first arrival wins).
    """
    ordered = sorted(segs, key=lambda s: (s.rel, s.arrival))
    chunks: list[tuple[bytes, bool]] = []
    cur = bytearray()
    chunk_gap = False
    cursor: int | None = 0 if (syn_seen and ordered and ordered[0].rel > 0) else None
    chunk_start = 0
    has_gap = False
    conflicts = 0
    tail_open = False

    def _flush() -> None:
        if cur:
            chunks.append((bytes(cur), chunk_gap))
            cur.clear()

    for s in ordered:
        if syn_seen and s.rel < 0:
            # Ignore or trim spurious pre-ISN sequence bytes when SYN established ISN+1 == 0
            if s.rel + len(s.data) <= 0:
                continue
            s = _TcpSegment(rel=0, data=s.data[-s.rel :], cut=s.cut, arrival=s.arrival)
        if cursor is None:
            cursor = s.rel
            chunk_start = s.rel
        if s.rel > cursor:
            _flush()
            has_gap = True
            chunk_gap = True
            cursor = s.rel
            chunk_start = s.rel
        end = s.rel + len(s.data)
        if s.rel < cursor and end > chunk_start and cur:
            ov_start = max(s.rel, chunk_start)
            ov_end = min(end, cursor)
            if ov_end > ov_start:
                cur_slice = bytes(cur[ov_start - chunk_start : ov_end - chunk_start])
                seg_slice = s.data[ov_start - s.rel : ov_end - s.rel]
                if cur_slice != seg_slice:
                    conflicts += 1
                    _flush()
                    has_gap = True
                    chunk_gap = True
                    chunk_start = cursor
        if end > cursor:
            cur.extend(s.data[max(0, cursor - s.rel) :])
            cursor = end
        tail_open = s.cut
        if s.cut:
            _flush()
            has_gap = True
            chunk_gap = True
            chunk_start = cursor
    _flush()
    return chunks, has_gap, conflicts, tail_open


@dataclass
class _DirectionView:
    safe_bytes: bytes
    redacted_spans: int
    candidates: list[str]
    has_gap: bool
    conflicts: int
    truncated: bool


def _render_flow_direction(
    flow: _FlowRecord,
    is_c2s: bool,
    *,
    may_be_cut_at_end: bool,
    compiled_custom: re.Pattern[str] | None,
) -> _DirectionView:
    """Assemble one flow direction and redact it (fail-closed at gaps / open tails)."""
    truncated = flow.c2s_truncated if is_c2s else flow.s2c_truncated
    if flow.proto == "TCP":
        segs = flow.c2s_segs if is_c2s else flow.s2c_segs
        syn_seen = flow.c2s_syn_seen if is_c2s else flow.s2c_syn_seen
        chunks, has_gap, conflicts, tail_open = _assemble_tcp_direction(segs, syn_seen=syn_seen)
    else:
        buf = flow.c2s_bytes if is_c2s else flow.s2c_bytes
        cuts_list = flow.c2s_udp_cuts if is_c2s else flow.s2c_udp_cuts
        if not buf:
            chunks = []
        elif not cuts_list:
            chunks = [(bytes(buf), False)]
        else:
            chunks = []
            prev = 0
            for cut_pos in cuts_list:
                if cut_pos > prev:
                    chunks.append((bytes(buf[prev:cut_pos]), prev > 0))
                    prev = cut_pos
            if prev < len(buf):
                chunks.append((bytes(buf[prev:]), prev > 0))
        has_gap, conflicts, tail_open = False, 0, False

    parts: list[bytes] = []
    spans = 0
    cands: list[str] = []
    for idx, (chunk, gap_before) in enumerate(chunks):
        is_last = idx == len(chunks) - 1
        trailing = (truncated or may_be_cut_at_end or tail_open) if is_last else True
        red = redact_flags_in_bytes(chunk, compiled_custom=compiled_custom, trailing_truncated=trailing)
        safe_part = _scrub_orphaned_gap_suffix(red.redacted_bytes) if gap_before else red.redacted_bytes
        parts.append(safe_part)
        spans += red.redacted_spans_count
        cands.extend(red.flag_candidates)
    return _DirectionView(
        safe_bytes=_TCP_GAP_MARKER.join(parts),
        redacted_spans=spans,
        candidates=cands,
        has_gap=has_gap,
        conflicts=conflicts,
        truncated=bool(truncated or tail_open),
    )


def _iter_raw_packets(
    blob_path: Path,
    *,
    max_packets: int,
    deadline: float,
) -> tuple[str, list[tuple[int, float, int, bytes]], bool, bool]:
    """Yield (link_type, ts_sec, orig_len, pkt_bytes) safely from PCAP or PCAPNG."""
    file_size = blob_path.stat().st_size
    if file_size < 24:
        raise UnsupportedPcapFormatError("File is too small to be a valid PCAP or PCAPNG capture")
    if file_size > MAX_PCAP_FILE_BYTES:
        raise ValueError(f"Capture file size ({file_size} B) exceeds {MAX_PCAP_FILE_BYTES}-byte safety limit")

    packets: list[tuple[int, float, int, bytes]] = []
    truncated_capture = False
    budget_exhausted = False

    with open(blob_path, "rb") as fh:
        head4 = fh.read(4)
        fh.seek(0)

        # 1. Classic libpcap
        if head4 in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
            endian = "<" if head4 in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            ns_scale = 1e-9 if head4 in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
            ghdr = fh.read(24)
            if len(ghdr) < 24:
                raise UnsupportedPcapFormatError("Truncated PCAP global header")
            _magic, _vmaj, _vmin, _tz, _sig, _snaplen, link_type = struct.unpack(f"{endian}IHHiIII", ghdr)

            while len(packets) < max_packets:
                if time.monotonic() >= deadline:
                    budget_exhausted = True
                    break
                phdr = fh.read(16)
                if not phdr:
                    break
                if len(phdr) < 16:
                    truncated_capture = True
                    break
                ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", phdr)
                if incl_len > MAX_PACKET_SNAPLEN:
                    truncated_capture = True
                    break
                pkt_data = fh.read(incl_len)
                if len(pkt_data) < incl_len:
                    truncated_capture = True
                    break
                packets.append((link_type, ts_sec + (ts_sub * ns_scale), orig_len, pkt_data))
            if fh.tell() < file_size and len(packets) >= max_packets:
                truncated_capture = True
            return "pcap", packets, truncated_capture, budget_exhausted

        # 2. PCAPNG
        if head4 == b"\x0a\x0d\x0d\x0a":
            endian = "<"
            ifaces: list[int] = []
            pos = 0
            while pos + 12 <= file_size and len(packets) < max_packets:
                if time.monotonic() >= deadline:
                    budget_exhausted = True
                    break
                fh.seek(pos)
                bhdr = fh.read(8)
                if len(bhdr) < 8:
                    truncated_capture = True
                    break
                btype_le = struct.unpack("<I", bhdr[:4])[0]
                if btype_le == 0x0A0D0D0A:
                    bom = fh.read(4)
                    if bom == b"\x4d\x3c\x2b\x1a":
                        endian = "<"
                    elif bom == b"\x1a\x2b\x3c\x4d":
                        endian = ">"
                    else:
                        raise UnsupportedPcapFormatError("Invalid PCAPNG Section Header byte-order magic")
                    ifaces = []

                btype, btotal = struct.unpack(f"{endian}II", bhdr[:8])
                if btotal < 12 or (pos + btotal) > file_size:
                    truncated_capture = True
                    break

                # Ensure stream sits at exact start of block body (pos + 8)
                fh.seek(pos + 8)
                body_len = btotal - 12
                if btype == 0x00000001 and body_len >= 8:  # Interface Description Block
                    ibuf = fh.read(8)
                    link_type, _res, _snap = struct.unpack(f"{endian}HHI", ibuf)
                    ifaces.append(link_type)
                elif btype == 0x00000006 and body_len >= 20:  # Enhanced Packet Block
                    ebuf = fh.read(20)
                    iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack(f"{endian}IIIII", ebuf)
                    if cap_len > MAX_PACKET_SNAPLEN or (20 + cap_len) > body_len:
                        truncated_capture = True
                        break
                    pkt_data = fh.read(cap_len)
                    if len(pkt_data) < cap_len:
                        truncated_capture = True
                        break
                    ltype = ifaces[iface_id] if iface_id < len(ifaces) else 1
                    ts_64 = (ts_hi << 32) | ts_lo
                    packets.append((ltype, ts_64 * 1e-6, orig_len, pkt_data))
                elif btype == 0x00000003 and body_len >= 4:  # Simple Packet Block
                    orig_len = struct.unpack(f"{endian}I", fh.read(4))[0]
                    cap_len = min(orig_len, body_len - 4, MAX_PACKET_SNAPLEN)
                    pkt_data = fh.read(cap_len)
                    ltype = ifaces[0] if ifaces else 1
                    packets.append((ltype, 0.0, orig_len, pkt_data))

                aligned_step = (btotal + 3) & ~3
                if aligned_step <= 0:
                    truncated_capture = True
                    break
                pos += aligned_step

            if pos < file_size and len(packets) >= max_packets:
                truncated_capture = True
            return "pcapng", packets, truncated_capture, budget_exhausted

    raise UnsupportedPcapFormatError(
        "Unsupported capture format (expected classic PCAP or PCAPNG magic header)"
    )


def _strip_link_layer(link_type: int, pkt: bytes) -> tuple[str, bytes]:
    """Return ('ipv4'|'ipv6'|'arp'|'other', network_payload)."""
    if link_type == 1:  # Ethernet II
        if len(pkt) < 14:
            return "other", b""
        ethertype = struct.unpack("!H", pkt[12:14])[0]
        off = 14
        if ethertype in (0x8100, 0x88A8) and len(pkt) >= 18:  # 802.1Q VLAN
            ethertype = struct.unpack("!H", pkt[16:18])[0]
            off = 18
        if ethertype == 0x0800:
            return "ipv4", pkt[off:]
        if ethertype == 0x86DD:
            return "ipv6", pkt[off:]
        if ethertype == 0x0806:
            return "arp", pkt[off:]
        return "other", b""

    if link_type == 113 and len(pkt) >= 16:  # Linux SLL v1
        proto = struct.unpack("!H", pkt[14:16])[0]
        return ("ipv4" if proto == 0x0800 else ("ipv6" if proto == 0x86DD else "other")), pkt[16:]

    if link_type == 276 and len(pkt) >= 20:  # Linux SLL v2
        proto = struct.unpack("!H", pkt[0:2])[0]
        return ("ipv4" if proto == 0x0800 else ("ipv6" if proto == 0x86DD else "other")), pkt[20:]

    if link_type in (101, 228, 229) and len(pkt) >= 1:  # Raw IP
        ver = pkt[0] >> 4
        if ver == 4:
            return "ipv4", pkt
        if ver == 6:
            return "ipv6", pkt

    if link_type == 0 and len(pkt) >= 4:  # BSD Loopback
        ver = pkt[4] >> 4 if len(pkt) > 4 else 0
        if ver == 4:
            return "ipv4", pkt[4:]
        if ver == 6:
            return "ipv6", pkt[4:]

    return "other", b""


def _parse_ip_layer(net_kind: str, net_bytes: bytes) -> tuple[str, str, int, bytes, str] | None:
    """Return (src_ip, dst_ip, ip_proto, transport_bytes, frag_state) or None.

    ``frag_state`` is ``"none"`` (unfragmented, including IPv6 atomic fragments), ``"first"`` (offset 0 with more
    fragments: transport header valid but payload incomplete) or ``"later"`` (non-zero fragment offset: the
    bytes are mid-datagram continuation data and MUST NOT be parsed as a transport header). IP fragment
    reassembly is intentionally not implemented.
    """
    if net_kind == "ipv4":
        if len(net_bytes) < 20:
            return None
        ihl = (net_bytes[0] & 0x0F) * 4
        if ihl < 20 or len(net_bytes) < ihl:
            return None
        tot_len = struct.unpack("!H", net_bytes[2:4])[0]
        end_idx = min(len(net_bytes), max(ihl, tot_len))
        flags_frag = struct.unpack("!H", net_bytes[6:8])[0]
        frag_off = (flags_frag & 0x1FFF) * 8
        more_frags = bool(flags_frag & 0x2000)
        frag_state = "later" if frag_off > 0 else ("first" if more_frags else "none")
        proto = net_bytes[9]
        src = str(ipaddress.IPv4Address(net_bytes[12:16]))
        dst = str(ipaddress.IPv4Address(net_bytes[16:20]))
        return src, dst, proto, net_bytes[ihl:end_idx], frag_state

    if net_kind == "ipv6":
        if len(net_bytes) < 40:
            return None
        payload_len = struct.unpack("!H", net_bytes[4:6])[0]
        nxt = net_bytes[6]
        src = str(ipaddress.IPv6Address(net_bytes[8:24]))
        dst = str(ipaddress.IPv6Address(net_bytes[24:40]))
        off = 40
        end_idx = min(len(net_bytes), 40 + payload_len) if payload_len > 0 else len(net_bytes)
        frag_state = "none"
        # Step past up to 4 standard IPv6 extension headers safely
        for _ in range(4):
            if nxt in (0, 43, 60) and off + 8 <= end_idx:
                ext_len = (net_bytes[off + 1] + 1) * 8
                nxt = net_bytes[off]
                off += ext_len
            elif nxt == 44 and off + 8 <= end_idx:
                frag_field = struct.unpack("!H", net_bytes[off + 2 : off + 4])[0]
                frag_off = frag_field & 0xFFF8
                more_frags = bool(frag_field & 0x1)
                nxt = net_bytes[off]
                off += 8
                if frag_off > 0:
                    frag_state = "later"
                    break
                if more_frags:
                    frag_state = "first"
                # offset 0 and M=0: atomic fragment, parsed like an unfragmented packet
            else:
                break
        if off > end_idx:
            return None
        return src, dst, nxt, net_bytes[off:end_idx], frag_state

    return None


def _decode_dns_name(msg: bytes, offset: int) -> tuple[str, int, bool]:
    """Decode a DNS domain name without premature pre-redaction truncation."""
    labels: list[str] = []
    pos = offset
    next_after_initial: int | None = None
    visited: set[int] = set()
    jumps = 0
    truncated = False

    while pos < len(msg):
        if len(labels) >= 64:
            truncated = True
            break
        length = msg[pos]
        if length == 0:
            if next_after_initial is None:
                next_after_initial = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(msg):
                return "", len(msg), True
            ptr = ((length & 0x3F) << 8) | msg[pos + 1]
            if next_after_initial is None:
                next_after_initial = pos + 2
            jumps += 1
            if jumps > 16 or ptr in visited or ptr >= len(msg):
                truncated = True
                break
            visited.add(ptr)
            pos = ptr
            continue
        if (length & 0xC0) != 0:
            truncated = True
            break
        end = pos + 1 + length
        if end > len(msg):
            truncated = True
            break
        lbl = msg[pos + 1 : end].decode("utf-8", errors="replace")
        labels.append(lbl)
        pos = end

    return (
        ".".join(labels),
        (next_after_initial if next_after_initial is not None else min(len(msg), pos + 1)),
        truncated,
    )


def _parse_dns_payload(
    payload: bytes,
    *,
    is_tcp: bool,
    compiled_custom: re.Pattern[str] | None = None,
    pkt_truncated: bool = False,
) -> tuple[dict[str, Any] | None, list[str]]:
    msg = payload[2:] if is_tcp else payload
    if len(msg) < 12:
        return None, []
    _txid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", msg[:12])
    if qdcount > 16 or ancount > 32 or (qdcount == 0 and ancount == 0):
        return None, []
    is_response = bool(flags & 0x8000)
    pos = 12
    queries: list[str] = []
    found_cands: list[str] = []
    qtype_str = "OTHER"

    for _ in range(min(qdcount, 4)):
        if pos >= len(msg):
            break
        qname, pos, q_trunc = _decode_dns_name(msg, pos)
        if pos + 4 > len(msg):
            break
        qtype, _qclass = struct.unpack("!HH", msg[pos : pos + 4])
        pos += 4
        qtype_str = _DNS_QTYPES.get(qtype, str(qtype))
        if qname:
            found_cands.extend(extract_flag_candidates(qname, compiled_custom=compiled_custom))
            queries.append(
                redact_forensics_text(
                    qname,
                    compiled_custom=compiled_custom,
                    trailing_truncated=pkt_truncated or q_trunc,
                    max_output_chars=253,
                )
            )

    answers: list[str] = []
    for _ in range(min(ancount, 8)):
        if pos >= len(msg):
            break
        _aname, pos, _aname_trunc = _decode_dns_name(msg, pos)
        if pos + 10 > len(msg):
            break
        atype, _aclass, _ttl, rdlen = struct.unpack("!HHIH", msg[pos : pos + 10])
        pos += 10
        if pos + rdlen > len(msg):
            break
        rdata = msg[pos : pos + rdlen]
        pos += rdlen
        if atype == 1 and rdlen == 4:
            answers.append(str(ipaddress.IPv4Address(rdata)))
        elif atype == 28 and rdlen == 16:
            answers.append(str(ipaddress.IPv6Address(rdata)))
        elif atype in (2, 5, 12):
            cname, _, c_trunc = _decode_dns_name(msg, pos - rdlen)
            if cname:
                found_cands.extend(extract_flag_candidates(cname, compiled_custom=compiled_custom))
                answers.append(
                    redact_forensics_text(
                        cname,
                        compiled_custom=compiled_custom,
                        trailing_truncated=pkt_truncated or c_trunc,
                        max_output_chars=253,
                    )
                )
        elif atype == 16 and rdlen >= 1:
            t_pos = 0
            txt_parts: list[str] = []
            txt_cut = False
            while t_pos < len(rdata):
                slen = rdata[t_pos]
                t_pos += 1
                if t_pos + slen > len(rdata):
                    txt_cut = True
                txt_parts.append(rdata[t_pos : t_pos + slen].decode("utf-8", errors="replace"))
                t_pos += slen
            if txt_parts:
                full_txt = "".join(txt_parts)
                found_cands.extend(extract_flag_candidates(full_txt, compiled_custom=compiled_custom))
                answers.append(
                    redact_forensics_text(
                        full_txt,
                        compiled_custom=compiled_custom,
                        trailing_truncated=(pkt_truncated or txt_cut),
                        max_output_chars=512,
                    )
                )

    if not queries and not answers:
        return None, []
    return (
        {
            "qr": "response" if is_response else "query",
            "qtype": qtype_str,
            "queries": queries,
            "answers": answers,
        },
        found_cands,
    )


def _parse_http_payload(
    payload: bytes,
    *,
    compiled_custom: re.Pattern[str] | None = None,
    pkt_truncated: bool = False,
) -> tuple[dict[str, Any] | None, list[str]]:
    if not payload or len(payload) < 8:
        return None, []
    _ = pkt_truncated
    head = payload[:65_536]
    found_cands: list[str] = []
    # Split on CRLF, bare LF, or bare CR so bare-\r lines cannot hide Host:/extra tokens or bypass flag matching.
    raw_parts = re.split(rb"(\r\n|\n|\r)", head)
    lines_with_sep = [
        (raw_parts[i], raw_parts[i + 1] if i + 1 < len(raw_parts) else b"")
        for i in range(0, len(raw_parts), 2)
    ]

    if head.startswith(_HTTP_METHODS):
        first_bytes, first_sep = lines_with_sep[0]
        req_line = first_bytes.decode("utf-8", errors="replace")
        req_line_trunc = first_sep != b"\r\n"
        found_cands.extend(extract_flag_candidates(req_line, compiled_custom=compiled_custom))
        parts = req_line.split(" ", 1)
        raw_method = parts[0] if parts else "HTTP"
        raw_tail = parts[1] if len(parts) > 1 else "/"
        m_ver = re.search(r"\sHTTP/\d+(?:\.\d+)?\s*$", raw_tail)
        raw_uri = (raw_tail[:m_ver.start()] if m_ver else raw_tail) or "/"
        method = redact_forensics_text(
            raw_method,
            compiled_custom=compiled_custom,
            trailing_truncated=False,
            max_output_chars=16,
        )
        uri = redact_forensics_text(
            raw_uri,
            compiled_custom=compiled_custom,
            trailing_truncated=(req_line_trunc or m_ver is not None),
            max_output_chars=512,
        )
        host = ""
        user_agent = ""
        for ln, sep in lines_with_sep[1:25]:
            is_unterminated = sep != b"\r\n"
            low = ln.lower()
            if low.startswith(b"host:"):
                raw_host = ln[5:].strip().decode("utf-8", errors="replace")
                found_cands.extend(extract_flag_candidates(raw_host, compiled_custom=compiled_custom))
                host = redact_forensics_text(
                    raw_host,
                    compiled_custom=compiled_custom,
                    trailing_truncated=is_unterminated,
                    max_output_chars=255,
                )
            elif low.startswith(b"user-agent:"):
                raw_ua = ln[11:].strip().decode("utf-8", errors="replace")
                found_cands.extend(extract_flag_candidates(raw_ua, compiled_custom=compiled_custom))
                user_agent = redact_forensics_text(
                    raw_ua,
                    compiled_custom=compiled_custom,
                    trailing_truncated=is_unterminated,
                    max_output_chars=255,
                )
        return (
            {"kind": "request", "method": method, "host": host, "uri": uri, "user_agent": user_agent},
            found_cands,
        )

    if re.match(rb"^HTTP/1\.\d+\s", head):
        first_bytes, first_sep = lines_with_sep[0]
        first_line = first_bytes.decode("utf-8", errors="replace")
        resp_line_trunc = first_sep != b"\r\n"
        found_cands.extend(extract_flag_candidates(first_line, compiled_custom=compiled_custom))
        red_first = redact_forensics_text(
            first_line,
            compiled_custom=compiled_custom,
            trailing_truncated=resp_line_trunc,
        )
        parts = red_first.split(" ", 1)
        raw_rest = parts[1] if len(parts) > 1 else ""
        # Redact the full status/reason span BEFORE space-splitting so flags containing spaces never leak halves.
        red_rest = redact_forensics_text(
            raw_rest,
            compiled_custom=compiled_custom,
            trailing_truncated=resp_line_trunc,
        )
        if red_rest == "[incomplete flag token redacted]" or red_rest.startswith("[incomplete flag token redacted]"):
            raw_status = ""
            raw_reason = red_rest
        else:
            rest_parts = red_rest.split(" ", 1)
            raw_status = rest_parts[0]
            raw_reason = rest_parts[1] if len(rest_parts) > 1 else ""
        status_code = redact_forensics_text(
            raw_status,
            compiled_custom=compiled_custom,
            trailing_truncated=resp_line_trunc,
            max_output_chars=8,
        )
        reason = redact_forensics_text(
            raw_reason,
            compiled_custom=compiled_custom,
            trailing_truncated=resp_line_trunc,
            max_output_chars=64,
        )
        return {"kind": "response", "status_code": status_code, "reason": reason}, found_cands

    return None, []


def _parse_tls_client_hello_sni(
    payload: bytes,
    *,
    compiled_custom: re.Pattern[str] | None = None,
    pkt_truncated: bool = False,
) -> tuple[str | None, list[str]]:
    """Safely extract and redact TLS ClientHello server_name (SNI) if present."""
    if len(payload) < 43 or payload[0] != 0x16:
        return None, []
    rec_len = struct.unpack("!H", payload[3:5])[0]
    rec_cut = (5 + rec_len) > len(payload)
    end_rec = min(len(payload), 5 + rec_len)
    if end_rec < 43 or payload[5] != 0x01:  # HandshakeType ClientHello == 1
        return None, []
    pos = 5 + 4 + 2 + 32
    if pos + 1 > end_rec:
        return None, []
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > end_rec:
        return None, []
    cs_len = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > end_rec:
        return None, []
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > end_rec:
        return None, []
    ext_total = struct.unpack("!H", payload[pos : pos + 2])[0]
    pos += 2
    ext_end = min(end_rec, pos + ext_total)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", payload[pos : pos + 4])
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:  # server_name
            list_len = struct.unpack("!H", payload[pos : pos + 2])[0]
            s_pos = pos + 2
            s_end = min(pos + ext_len, s_pos + list_len)
            while s_pos + 3 <= s_end:
                name_type = payload[s_pos]
                name_len = struct.unpack("!H", payload[s_pos + 1 : s_pos + 3])[0]
                s_pos += 3
                if s_pos + name_len > s_end:
                    break
                if name_type == 0:
                    raw_sni = payload[s_pos : s_pos + name_len].decode("utf-8", errors="replace")
                    cands = extract_flag_candidates(raw_sni, compiled_custom=compiled_custom)
                    safe_sni = redact_forensics_text(
                        raw_sni,
                        compiled_custom=compiled_custom,
                        trailing_truncated=(pkt_truncated or rec_cut),
                        max_output_chars=253,
                    )
                    return safe_sni, cands
                s_pos += name_len
        pos += ext_len
    return None, []


def run_pcap_forensics(
    blob_path: Path,
    *,
    mode: str = "summary",
    max_packets: int = 5000,
    stream_index: int = 0,
    direction: str = "both",
    flag_regex: str | None = None,
    compiled_custom: re.Pattern[str] | None = None,
    budget_seconds: float = 1.5,
) -> tuple[dict[str, Any], list[str]]:
    """Run offline pure-Python PCAP/PCAPNG summary or TCP/UDP stream payload inspection."""
    if mode not in ("summary", "stream"):
        raise ValueError(f"Unsupported PCAP forensics mode: '{mode}'")
    if direction not in ("both", "client_to_server", "server_to_client"):
        raise ValueError(f"Unsupported stream direction: '{direction}'")

    capped_packets = max(1, min(max_packets, MAX_PACKETS_SCANNED))
    deadline = time.monotonic() + max(0.1, budget_seconds)
    resolved_custom = (
        compiled_custom
        if compiled_custom is not None
        else (compile_safe_flag_regex(flag_regex) if flag_regex and flag_regex.strip() else None)
    )

    container_fmt, raw_packets, truncated_cap, budget_exhausted = _iter_raw_packets(
        blob_path, max_packets=capped_packets, deadline=deadline
    )

    proto_counts: Counter[str] = Counter()
    conv_counts: Counter[tuple[str, str, str]] = Counter()
    conv_bytes: Counter[tuple[str, str, str]] = Counter()
    flows_by_key: dict[tuple[str, str, int, str, int], _FlowRecord] = {}
    ordered_flows: list[_FlowRecord] = []
    dns_events: list[dict[str, Any]] = []
    http_events: list[dict[str, Any]] = []
    tls_events: list[dict[str, Any]] = []
    raw_candidates: list[str] = []
    cand_seen: set[str] = set()
    total_captured_bytes = 0
    total_reassembled = 0

    def _add_cands(vals: list[str]) -> None:
        for v in vals:
            if v and v not in cand_seen and len(raw_candidates) < 50:
                cand_seen.add(v)
                raw_candidates.append(v)

    for pkt_idx, (ltype, _ts, orig_len, pkt_bytes) in enumerate(raw_packets, start=1):
        if time.monotonic() >= deadline:
            budget_exhausted = True
            break
        pkt_was_snaplen_cut = orig_len > len(pkt_bytes)
        total_captured_bytes += len(pkt_bytes)
        net_kind, net_payload = _strip_link_layer(ltype, pkt_bytes)
        if net_kind == "arp":
            proto_counts["ARP"] += 1
            continue
        if net_kind not in ("ipv4", "ipv6"):
            proto_counts["OTHER_L2"] += 1
            continue

        parsed_ip = _parse_ip_layer(net_kind, net_payload)
        if parsed_ip is None:
            proto_counts["MALFORMED_IP"] += 1
            continue
        src_ip, dst_ip, ip_proto, trans, frag_state = parsed_ip

        if frag_state == "later":
            # Mid-datagram continuation bytes of an un-reassembled IP fragment: never a transport header.
            # Count it, scan raw bytes for complete flag candidates only, and keep it out of all flows/ports.
            proto_counts["IP_FRAGMENT"] += 1
            if len(trans) > 4:
                _add_cands(redact_flags_in_bytes(trans, compiled_custom=resolved_custom).flag_candidates)
            continue
        if frag_state == "first":
            # Transport header is valid but the payload continues in fragments we do not reassemble.
            pkt_was_snaplen_cut = True

        if ip_proto == 1 or ip_proto == 58:
            p_label = "ICMP" if ip_proto == 1 else "ICMPv6"
            proto_counts[p_label] += 1
            pair = (min(src_ip, dst_ip), max(src_ip, dst_ip), p_label)
            conv_counts[pair] += 1
            conv_bytes[pair] += len(trans)
            if len(trans) > 4:
                _add_cands(redact_flags_in_bytes(trans, compiled_custom=resolved_custom).flag_candidates)
            continue

        sport = 0
        dport = 0
        app_payload = b""
        t_name = f"IP_{ip_proto}"
        tcp_seq = 0
        tcp_flags = 0

        if ip_proto == 6 and len(trans) >= 20:  # TCP
            t_name = "TCP"
            sport, dport = struct.unpack("!HH", trans[:4])
            tcp_seq = struct.unpack("!I", trans[4:8])[0]
            tcp_flags = trans[13]
            doff = (trans[12] >> 4) * 4
            if 20 <= doff <= len(trans):
                app_payload = trans[doff:]
        elif ip_proto == 17 and len(trans) >= 8:  # UDP
            t_name = "UDP"
            sport, dport = struct.unpack("!HH", trans[:4])
            app_payload = trans[8:]
        else:
            proto_counts[t_name] += 1
            continue

        proto_counts[t_name] += 1
        ip_pair = (min(src_ip, dst_ip), max(src_ip, dst_ip), t_name)
        conv_counts[ip_pair] += 1
        conv_bytes[ip_pair] += len(pkt_bytes)

        ep_a = (src_ip, sport)
        ep_b = (dst_ip, dport)
        canon_key = (
            (t_name, src_ip, sport, dst_ip, dport)
            if ep_a <= ep_b
            else (t_name, dst_ip, dport, src_ip, sport)
        )
        flow = flows_by_key.get(canon_key)
        if flow is None and len(ordered_flows) < MAX_STREAMS:
            flow = _FlowRecord(
                stream_index=len(ordered_flows),
                proto=t_name,
                client_ip=src_ip,
                client_port=sport,
                server_ip=dst_ip,
                server_port=dport,
            )
            flows_by_key[canon_key] = flow
            ordered_flows.append(flow)

        if flow is not None:
            flow.packet_count += 1
            flow.total_payload_bytes += len(app_payload)
            is_c2s = (src_ip == flow.client_ip and sport == flow.client_port)
            if t_name == "TCP" and (tcp_flags & _TCP_FLAG_SYN):
                flow.note_tcp_syn(is_c2s, tcp_seq)
            if app_payload:
                if total_reassembled >= MAX_TOTAL_REASSEMBLED_BYTES:
                    flow._mark_truncated(is_c2s)
                elif t_name == "TCP":
                    total_reassembled += flow.add_tcp_segment(
                        is_c2s,
                        tcp_seq,
                        tcp_flags,
                        app_payload,
                        cut=pkt_was_snaplen_cut,
                        arrival=pkt_idx,
                        budget=MAX_TOTAL_REASSEMBLED_BYTES - total_reassembled,
                    )
                else:
                    target_buf = flow.c2s_bytes if is_c2s else flow.s2c_bytes
                    cuts_list = flow.c2s_udp_cuts if is_c2s else flow.s2c_udp_cuts
                    rem_flow = MAX_STREAM_BYTES - len(target_buf)
                    rem_global = MAX_TOTAL_REASSEMBLED_BYTES - total_reassembled
                    allow = min(len(app_payload), rem_flow, rem_global)
                    if allow > 0:
                        target_buf.extend(app_payload[:allow])
                        total_reassembled += allow
                    if allow < len(app_payload) or pkt_was_snaplen_cut:
                        flow._mark_truncated(is_c2s)
                        cuts_list.append(len(target_buf))

        if not app_payload:
            continue

        if mode == "stream":
            if flow is not None and flow.stream_index == stream_index:
                pkt_red = redact_flags_in_bytes(app_payload, compiled_custom=resolved_custom)
                _add_cands(pkt_red.flag_candidates)
            continue

        # Scan packet payload for ASCII/UTF-16 flags
        pkt_red = redact_flags_in_bytes(app_payload, compiled_custom=resolved_custom)
        _add_cands(pkt_red.flag_candidates)

        # Protocol-specific extraction (redacted before presentation slicing)
        if (sport == 53 or dport == 53) and len(dns_events) < MAX_PROTOCOL_ITEMS:
            dns_info, dns_cands = _parse_dns_payload(
                app_payload,
                is_tcp=(t_name == "TCP"),
                compiled_custom=resolved_custom,
                pkt_truncated=pkt_was_snaplen_cut,
            )
            if dns_info is not None:
                proto_counts["DNS"] += 1
                _add_cands(dns_cands)
                dns_events.append(
                    {
                        "packet": pkt_idx,
                        "src": src_ip,
                        "dst": dst_ip,
                        **dns_info,
                    }
                )

        http_info, http_cands = (
            _parse_http_payload(
                app_payload,
                compiled_custom=resolved_custom,
                pkt_truncated=pkt_was_snaplen_cut,
            )
            if t_name == "TCP"
            else (None, [])
        )
        if http_info is not None and len(http_events) < MAX_PROTOCOL_ITEMS:
            proto_counts["HTTP"] += 1
            _add_cands(http_cands)
            http_events.append(
                {
                    "packet": pkt_idx,
                    "src": f"{src_ip}:{sport}",
                    "dst": f"{dst_ip}:{dport}",
                    **http_info,
                }
            )

        if t_name == "TCP":
            sni, sni_cands = _parse_tls_client_hello_sni(
                app_payload,
                compiled_custom=resolved_custom,
                pkt_truncated=pkt_was_snaplen_cut,
            )
            if sni is not None and len(tls_events) < MAX_PROTOCOL_ITEMS:
                proto_counts["TLS"] += 1
                _add_cands(sni_cands)
                tls_events.append(
                    {
                        "packet": pkt_idx,
                        "src": f"{src_ip}:{sport}",
                        "dst": f"{dst_ip}:{dport}",
                        "server_name": sni,
                    }
                )

    if mode == "stream":
        if stream_index < 0 or stream_index >= len(ordered_flows):
            raise ValueError(
                f"Requested stream_index {stream_index} not found (available streams: 0..{max(0, len(ordered_flows) - 1)})"
            )
        fl = ordered_flows[stream_index]
        may_be_cut_at_end = truncated_cap or budget_exhausted
        views: list[_DirectionView] = []
        if direction in ("both", "client_to_server"):
            views.append(
                _render_flow_direction(
                    fl, True, may_be_cut_at_end=may_be_cut_at_end, compiled_custom=resolved_custom
                )
            )
        if direction in ("both", "server_to_client"):
            views.append(
                _render_flow_direction(
                    fl, False, may_be_cut_at_end=may_be_cut_at_end, compiled_custom=resolved_custom
                )
            )
        for v in views:
            _add_cands(v.candidates)
        sep = (
            b"\n--- [server_to_client] ---\n"
            if len(views) == 2 and views[0].safe_bytes and views[1].safe_bytes
            else b""
        )
        safe_bytes = sep.join(v.safe_bytes for v in views) if sep else b"".join(v.safe_bytes for v in views)
        redacted_spans = sum(v.redacted_spans for v in views)
        stream_trunc = any(v.truncated for v in views) or may_be_cut_at_end
        seq_gap = any(v.has_gap for v in views)
        overlap_conflicts = sum(v.conflicts for v in views)

        ascii_raw = "".join(
            chr(b) if (32 <= b < 127 or b in (9, 10, 13)) else "."
            for b in safe_bytes
        )
        ascii_view = redact_forensics_text(
            ascii_raw,
            compiled_custom=resolved_custom,
            trailing_truncated=stream_trunc,
            max_output_chars=16_384,
        )

        return (
            {
                "mode": "stream",
                "container": container_fmt,
                "stream_index": fl.stream_index,
                "protocol": fl.proto,
                "client": f"{fl.client_ip}:{fl.client_port}",
                "server": f"{fl.server_ip}:{fl.server_port}",
                "packet_count": fl.packet_count,
                "direction": direction,
                "reassembled_bytes": len(safe_bytes),
                "stream_truncated": stream_trunc or len(safe_bytes) > 16_384,
                "budget_exhausted": budget_exhausted,
                "redacted_spans_count": redacted_spans,
                "sequence_gap_detected": seq_gap,
                "overlap_conflicts": overlap_conflicts,
                "ascii_preview": ascii_view,
                "hex_lines": format_hex_lines(safe_bytes[:512], base_offset=0),
                "limitations": (
                    "Pure-Python bounded payload stream assembler (capped at "
                    "64 KiB/direction and 4 MiB total; zero DNS lookups or active sockets; cooperative 1.5s budget)."
                ),
            },
            raw_candidates,
        )

    # Summary mode: scan correctly assembled (sequence-ordered, gap-aware) bounded flow data so candidates
    # split across contiguous TCP segments are detected and vaulted, not only single-packet payloads.
    flow_gap: dict[int, bool] = {}
    may_be_cut_at_end_summary = truncated_cap or budget_exhausted
    for fl in ordered_flows:
        if time.monotonic() >= deadline:
            budget_exhausted = True
            break
        gap_here = False
        for is_c2s_dir in (True, False):
            view = _render_flow_direction(
                fl,
                is_c2s_dir,
                may_be_cut_at_end=may_be_cut_at_end_summary,
                compiled_custom=resolved_custom,
            )
            _add_cands(view.candidates)
            gap_here = gap_here or view.has_gap
        flow_gap[fl.stream_index] = gap_here

    conversations = [
        {
            "endpoint_a": ep_a,
            "endpoint_b": ep_b,
            "protocol": pr,
            "packets": cnt,
            "bytes": conv_bytes[(ep_a, ep_b, pr)],
        }
        for (ep_a, ep_b, pr), cnt in conv_counts.most_common(50)
    ]
    streams_table = [
        {
            "stream_index": fl.stream_index,
            "protocol": fl.proto,
            "client": f"{fl.client_ip}:{fl.client_port}",
            "server": f"{fl.server_ip}:{fl.server_port}",
            "packets": fl.packet_count,
            "payload_bytes": fl.total_payload_bytes,
            "truncated": fl.c2s_truncated or fl.s2c_truncated,
            "sequence_gap": flow_gap.get(fl.stream_index, False),
        }
        for fl in ordered_flows[:MAX_STREAMS]
    ]

    summary_payload = redact_flags_in_structure(
        {
            "mode": "summary",
            "container": container_fmt,
            "packets_scanned": len(raw_packets),
            "captured_bytes_scanned": total_captured_bytes,
            "truncated_capture": truncated_cap,
            "budget_exhausted": budget_exhausted,
            "protocol_counts": dict(proto_counts),
            "conversations": conversations,
            "streams": streams_table,
            "dns_events": dns_events,
            "http_events": http_events,
            "tls_events": tls_events,
            "limitations": (
                "Offline pure-Python PCAP/PCAPNG inspector capped at 25 MiB file size, 10,000 packets, "
                "256 streams (64 KiB/stream, 4 MiB aggregate), and a cooperative 1.5s inter-packet budget. "
                "For deep Wireshark protocol trees, run the allowlisted 'tshark' offline job."
            ),
        },
        compiled_custom=resolved_custom,
    )
    return summary_payload, raw_candidates
