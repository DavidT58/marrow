"""Tests of api_load.py: python3 -m unittest discover -s tools/cluster"""
import io
import unittest

import api_load


class ReadReplyTest(unittest.TestCase):
    def test_pipelined_replies_with_either_framing(self):
        stream = io.BytesIO(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"3\r\n[1,\r\n2;name=value\r\n2]\r\n0\r\nTrailer: x\r\n\r\n"
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 2\r\n\r\n{}")
        taken = []
        self.assertEqual(api_load.read_reply(stream, taken.append), (200, b"[1,2]"))
        self.assertEqual(api_load.read_reply(stream, taken.append), (503, b"{}"))
        self.assertEqual(sum(taken), 7)  # the pace counts the bodies

    def test_a_reply_cut_within_a_chunk_is_a_failure_of_the_load(self):
        stream = io.BytesIO(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n[1,")
        with self.assertRaises(api_load.FAILURES):
            api_load.read_reply(stream, lambda size: None)


if __name__ == "__main__":
    unittest.main()
