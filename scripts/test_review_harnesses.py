#!/usr/bin/env python3
"""Regression tests for the F2/F6 evidence harnesses (synthetic unit fixtures)."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import gui_shot_check as shot
import measure_perf as perf

ROOT = Path(__file__).resolve().parent.parent


class HarnessTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory(dir=ROOT / "target/wo23-tmp")
        self.addCleanup(self.work.cleanup)
        self.ppm = Path(self.work.name) / "fixture.ppm"

    def frame(self, colour):
        self.ppm.write_bytes(b"P6\n16 16\n255\n" + bytes(colour) * 256)

    def test_expected_theme_and_wrong_theme(self):
        self.frame((27, 27, 27))
        self.assertEqual(shot.check(self.ppm, "dark"), 0)
        self.assertEqual(shot.check(self.ppm, "light"), 1)

    def test_wrong_surface_colour_is_rejected(self):
        self.frame((38, 38, 38))
        self.assertEqual(shot.check(self.ppm, "dark"), 1)

    def test_truncated_grab_is_rejected(self):
        self.ppm.write_bytes(b"P6\n16 16\n255\nabc")
        with self.assertRaises(SystemExit):
            shot.check(self.ppm, "dark")

    def test_png_conversion(self):
        self.frame((248, 248, 248))
        out = self.ppm.with_suffix(".png")
        shot.to_png(self.ppm, out)
        self.assertTrue(out.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))

    def test_unsampled_child_is_not_reported_as_zero_memory(self):
        with patch.object(perf, "run", return_value=(1, 0, 0)):
            with self.assertRaises(SystemExit):
                perf.report("unsampled fixture", ["ignored"], 1)

    def test_failed_child_is_not_a_successful_benchmark(self):
        with patch.object(perf, "run", return_value=(1, 100, 1)):
            with self.assertRaises(SystemExit):
                perf.report("failed fixture", ["ignored"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
