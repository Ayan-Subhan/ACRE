"""Feature extraction from raw packet captures.

One pass over a capture produces the three views the multi-view pipeline needs:
flow statistics (A), protocol sequences (B), and host-window behaviour (C).
See docs/gotham-implementation-plan.md section 3.
"""
from acre.extract.gotham import (
    LABEL_MAP,
    LabelIndex,
    extract_device,
    list_devices,
)

__all__ = ["LABEL_MAP", "LabelIndex", "extract_device", "list_devices"]
