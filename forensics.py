"""Transparent block scoring for review, not a fraud classifier."""
import argparse
import io
import json
from pathlib import Path
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageStat

BLOCK = 16


def jpeg(image, quality):
    stream = io.BytesIO()
    image.convert("RGB").save(stream, format="JPEG", quality=quality)
    stream.seek(0)
    with Image.open(stream) as decoded:
        return decoded.convert("RGB")


def ela(image, quality=85):
    rgb = image.convert("RGB")
    return ImageChops.difference(rgb, jpeg(rgb, quality)).convert("L")


def reference_difference(image, reference):
    if image.size != reference.size:
        raise ValueError("reference and suspect must have identical dimensions")
    return ImageChops.difference(image.convert("RGB"), reference.convert("RGB")).convert("L")


def blocks(size, block=BLOCK):
    if block <= 0:
        raise ValueError("block must be positive")
    w, h = size
    for y in range(0, h, block):
        for x in range(0, w, block):
            yield (x, y, min(x+block, w), min(y+block, h))


def score(difference, threshold, block=BLOCK, smooth=True):
    if not 0 <= threshold <= 255:
        raise ValueError("threshold outside 0..255")
    filtered = difference.filter(ImageFilter.MedianFilter(3)) if smooth else difference
    return [{"box": box, "mean": round(ImageStat.Stat(filtered.crop(box)).mean[0], 4),
             "flagged": ImageStat.Stat(filtered.crop(box)).mean[0] >= threshold}
            for box in blocks(filtered.size, block)]


def visualize(image, scores):
    result = image.convert("RGB").copy()
    draw = ImageDraw.Draw(result)
    for row in scores:
        x, y, r, b = row["box"]
        if row["flagged"]:
            draw.rectangle((x,y,r-1,b-1), outline="red", width=2)
    return result


def analyze(image, reference=None, threshold=None):
    diff = ela(image) if reference is None else reference_difference(image, reference)
    chosen = (4 if reference is None else 8) if threshold is None else threshold
    scores = score(diff, chosen)
    return {"method": "ela" if reference is None else "reference",
            "threshold": chosen, "blocks": scores}, diff


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("image", type=Path)
    p.add_argument("--reference", type=Path)
    p.add_argument("--threshold", type=float)
    p.add_argument("--output", type=Path, default=Path("outputs/analysis"))
    args = p.parse_args()
    with Image.open(args.image) as loaded:
        image = loaded.convert("RGB")
    reference = None
    if args.reference:
        with Image.open(args.reference) as loaded:
            reference = loaded.convert("RGB")
    report, diff = analyze(image, reference, args.threshold)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output/"report.json").write_text(json.dumps(report, indent=2)+"\n")
    diff.point(lambda v: min(255, v*5)).save(args.output/"amplified_difference.png")
    visualize(image, report["blocks"]).save(args.output/"flagged_blocks.png")


if __name__ == "__main__":
    main()
