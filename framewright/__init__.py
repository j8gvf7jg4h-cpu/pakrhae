"""FrameWright — an industrial Modbus frame parser and diagnostic suite.

Reads a capture of Modbus RTU, Modbus ASCII or Modbus TCP traffic and answers,
frame by frame, not only *whether* a frame is valid but *why* it is not:
the field, the byte offset, the rule that was broken and the most likely repair.

Python 3.11+ standard library only.  No network, no third-party runtime dependency.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
