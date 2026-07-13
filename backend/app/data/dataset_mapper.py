def map_protocol(proto):
    p = str(proto).lower().strip()
    if 'tcp' in p: return 1
    if 'udp' in p: return 2
    if 'icmp' in p: return 3
    return 0

def map_cicids(row):
    return {
        "duration": row.get("Flow Duration", 0),
        "protocol": 0, # protocol is not natively provided in the same way, setting to 0 or we could try to infer from port but this allows it to work without failing.
        "src_bytes": row.get("Total Length of Fwd Packets", 0),
        "dst_bytes": row.get("Total Length of Bwd Packets", 0),
        "packets": row.get("Total Fwd Packets", 0) + row.get("Total Backward Packets", 0),
    }


def map_unsw(row):
    return {
        "duration": row.get("dur", 0),
        "protocol": map_protocol(row.get("proto", 0)),
        "src_bytes": row.get("sbytes", 0),
        "dst_bytes": row.get("dbytes", 0),
        "packets": row.get("spkts", 0) + row.get("dpkts", 0),
    }


def map_nslkdd(row):
    return {
        "duration": row.get("duration", 0),
        "protocol": map_protocol(row.get("protocol_type", 0)),
        "src_bytes": row.get("src_bytes", 0),
        "dst_bytes": row.get("dst_bytes", 0),
        "packets": 0,
    }