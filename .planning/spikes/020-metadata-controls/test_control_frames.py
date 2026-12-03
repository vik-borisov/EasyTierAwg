"""Regression checks for the extended-length boundary observed in GSD 020."""

import asyncio
import unittest

from run_local import frame


class BrowserFrameTests(unittest.IsolatedAsyncioTestCase):
    async def test_short_and_extended_lengths(self):
        mask = b"test"
        for size in (0, 1, 125, 126, 127, 128, 4096):
            with self.subTest(size=size):
                payload = bytes(index % 251 for index in range(size))
                length = bytes([128 | size]) if size < 126 else b"\xfe" + size.to_bytes(2, "big")
                masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
                reader = asyncio.StreamReader()
                reader.feed_data(b"\x82" + length + mask + masked)
                reader.feed_eof()
                self.assertEqual(await frame(reader), (0x82, payload))

    async def test_unmasked_and_unsupported_large_frame(self):
        for data in (b"\x82\x01", b"\x82\xff"):
            with self.subTest(header=data):
                reader = asyncio.StreamReader()
                reader.feed_data(data)
                reader.feed_eof()
                with self.assertRaises(ValueError):
                    await frame(reader)


if __name__ == "__main__":
    unittest.main()
