from __future__ import annotations

import ipaddress

import numpy as np


def print_ips(multi_addresses):
    """
    Pure-Python fallback for the original Cython helper.
    """
    arr = np.asarray(multi_addresses)
    if arr.ndim == 1:
        arr = arr.reshape(1, -1)

    out: list[str] = []
    for row in arr:
        nibbles = [max(0, min(15, int(v))) for v in row[:32]]
        hex32 = "".join(format(v, "x") for v in nibbles)
        out.append(ipaddress.IPv6Address(int(hex32, 16)).exploded)
    return out
