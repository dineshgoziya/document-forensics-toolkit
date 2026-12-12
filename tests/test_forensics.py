import tempfile
import unittest
from pathlib import Path
from PIL import Image
from forensics import analyze, blocks, ela, reference_difference, score
from experiment import fixture, metrics


class ForensicsTests(unittest.TestCase):
    def test_same_reference_zero(self):
        image = Image.new("RGB",(32,32),"white")
        report, diff = analyze(image, image)
        self.assertEqual(diff.getextrema(), (0,0))
        self.assertFalse(any(x["flagged"] for x in report["blocks"]))

    def test_localized_difference(self):
        a = Image.new("RGB",(32,32),"white")
        b = a.copy()
        b.paste("black",(0,0,16,16))
        report, _ = analyze(b, a)
        self.assertEqual([r["box"] for r in report["blocks"] if r["flagged"]], [(0,0,16,16)])

    def test_size_mismatch(self):
        with self.assertRaises(ValueError):
            reference_difference(Image.new("RGB",(10,10)),Image.new("RGB",(9,10)))

    def test_partial_blocks(self):
        self.assertEqual(list(blocks((17,18)))[-1], (16,16,17,18))

    def test_ela_dimensions_and_mode(self):
        result = ela(Image.new("RGB",(17,18),"white"))
        self.assertEqual((result.mode,result.size), ("L",(17,18)))

    def test_fixture_deterministic(self):
        a = fixture(100,"strong")
        b = fixture(100,"strong")
        self.assertEqual([x.tobytes() for x in a], [x.tobytes() for x in b])
        self.assertEqual(a[2].histogram()[255], 1024)

    def test_clean_mask(self):
        for kind in ("clean","benign_reencode"):
            self.assertEqual(fixture(100,kind)[2].getextrema(), (0,0))

    def test_metric_math(self):
        result = metrics({"tp":2,"fp":1,"tn":3,"fn":2})
        self.assertEqual(result["precision"],.666667)
        self.assertEqual(result["recall"],.5)
        self.assertEqual(result["f1"],.571429)

    def test_threshold_validation(self):
        with self.assertRaises(ValueError):
            score(Image.new("L",(10,10)), -1)
