#!/usr/bin/env python3
"""TCP stream reassembly using Scapy."""

import hashlib
from collections import defaultdict
from scapy.all import TCP, IP, IPv6, Raw


def reassemble_streams(packets) -> dict:
    """
    Reassemble TCP streams from a list of Scapy packets.
    Returns a dict keyed by stream_id.
    """
    raw_streams = defaultdict(lambda: {"client_to_server": [], "server_to_client": []})
    stream_meta = {}

    for pkt in packets:
        if TCP not in pkt:
            continue

        src_ip = pkt[IP].src if IP in pkt else (pkt[IPv6].src if IPv6 in pkt else None)
        dst_ip = pkt[IP].dst if IP in pkt else (pkt[IPv6].dst if IPv6 in pkt else None)

        if not src_ip or not dst_ip:
            continue

        src_port = pkt[TCP].sport
        dst_port = pkt[TCP].dport
        ts = float(pkt.time)

        # Canonical key: lowest pair first
        pair = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
        stream_id = hashlib.md5(str(pair).encode()).hexdigest()[:16]

        if stream_id not in stream_meta:
            stream_meta[stream_id] = {
                "srcIp": pair[0][0],
                "srcPort": pair[0][1],
                "dstIp": pair[1][0],
                "dstPort": pair[1][1],
            }

        if Raw in pkt:
            payload = bytes(pkt[Raw])
            # Determine direction based on canonical ordering
            is_client = (src_ip, src_port) == pair[0]
            direction = "client" if is_client else "server"

            # Try UTF-8 decode, fall back to hex
            try:
                decoded = payload.decode("utf-8", errors="strict")
                encoding = "utf8"
            except UnicodeDecodeError:
                decoded = payload.hex()
                encoding = "hex"

            raw_streams[stream_id][
                "client_to_server" if direction == "client" else "server_to_client"
            ].append({
                "direction": direction,
                "timestamp": round(ts * 1000, 3),
                "payload": decoded,
                "encoding": encoding,
            })

    result = {}
    for stream_id, data in raw_streams.items():
        meta = stream_meta.get(stream_id, {})
        # Merge and sort segments by timestamp
        all_segments = data["client_to_server"] + data["server_to_client"]
        all_segments.sort(key=lambda s: s["timestamp"])

        result[stream_id] = {
            "streamId": stream_id,
            "srcIp": meta.get("srcIp", ""),
            "srcPort": meta.get("srcPort", 0),
            "dstIp": meta.get("dstIp", ""),
            "dstPort": meta.get("dstPort", 0),
            "protocol": "TCP",
            "segments": all_segments[:500],  # Limit segments per stream
        }

    return result
