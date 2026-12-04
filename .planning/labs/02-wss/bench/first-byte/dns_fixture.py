#!/usr/bin/env python3
"""Timestamp the existing fixture's A/AAAA request parsing and response construction."""
import time
import original_dns as old
from original_dns import ADDRESSES, CLIENT, HOST


if __name__ == "__main__":
    original_response = old.response
    def response(data, order):
        begin = time.monotonic_ns()
        result = original_response(data, order)
        if result is None:
            return None
        payload, info = result
        return payload, {**info, "request_parsing_ns": begin, "response_prepared_ns": time.monotonic_ns()}
    old.response = response
    old.main()
