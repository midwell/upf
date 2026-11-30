#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
# SPDX-License-Identifier: Apache-2.0

import contextlib
import io
import unittest

from conf.li_egress import egress_queue_packets


def quietly(fn, env):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        return fn(env), err.getvalue()


class TestEgressQueuePackets(unittest.TestCase):
    def test_unset_is_the_maximum(self):
        self.assertEqual(egress_queue_packets({}), 16384)

    def test_a_power_of_two_in_range_is_taken(self):
        for size in (4, 1024, 16384):
            self.assertEqual(quietly(egress_queue_packets, {"LI_EGRESS_QUEUE_PACKETS": str(size)}), (size, ""))

    def test_a_value_bess_refuses_falls_back_and_says_so(self):
        # Each of these fails Queue::SetSize, which would leave the UPF with no pipeline.
        for raw in ("32768", "2", "1000", "0", "-16", "lots", "16384.0"):
            size, err = quietly(egress_queue_packets, {"LI_EGRESS_QUEUE_PACKETS": raw})
            self.assertEqual(size, 16384, raw)
            self.assertIn("LI_EGRESS_QUEUE_PACKETS", err, raw)


if __name__ == "__main__":
    unittest.main()
