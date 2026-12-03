"""Deterministic application messages for fresh browser WSS controls."""

PATTERNS = ("header64", "small-events", "boundary-sweep", "bulk")
BOUNDARIES = (0, 1, 16, 32, 48, 64, 80, 96, 125, 126, 127, 128)


def sizes(pattern, index):
    if pattern == "header64":
        return [64, 512 + 16 * (index % 3), 7, 128]
    if pattern == "small-events":
        return [[8, 12, 16, 24][index % 4], 12, 16, 24, 32]
    if pattern == "boundary-sweep":
        return [BOUNDARIES[index % len(BOUNDARIES)], 126, 125, 2]
    if pattern == "bulk":
        return [4096, 1024, 256, 1]
    raise ValueError(f"unknown pattern {pattern}")


def payload(index, message, size):
    return bytes((index * 17 + message * 29 + position * 7) % 251 for position in range(size))
