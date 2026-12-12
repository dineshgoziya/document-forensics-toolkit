"""Generate reproducible synthetic documents and evaluate known tamper masks."""
import argparse
import json
import random
from pathlib import Path
from PIL import Image, ImageDraw, ImageStat
from forensics import jpeg, analyze, visualize

SIZE = (320, 224)


def fixture(seed, kind):
    rng = random.Random(seed)
    original = Image.new("RGB", SIZE, (247, 246, 240))
    draw = ImageDraw.Draw(original)
    draw.rectangle((12, 12, 307, 49), fill=(30, 61, 90))
    draw.text((22, 24), "SYNTHETIC VERIFICATION", fill="white")
    for y, label in [(65,"RECORD"), (95,"DATE"), (125,"STATUS"), (155,"REFERENCE")]:
        draw.text((20, y), label, fill="black")
        draw.text((125, y), f"DEMO-{rng.randint(10000,99999)}", fill=(35,35,35))
        draw.line((18,y+19,302,y+19), fill=(172,172,172))
    # Synthetic paper/scanner variation, fixed per seed.
    pixels = original.load()
    for y in range(SIZE[1]):
        for x in range(SIZE[0]):
            delta = rng.randint(-2,2)
            pixels[x,y] = tuple(max(0,min(255,c+delta)) for c in pixels[x,y])
    reference = jpeg(original, 92)
    suspect = reference.copy()
    mask = Image.new("L", SIZE)
    if kind in ("strong", "subtle"):
        x = rng.choice((112,128,144,160))
        y = rng.choice((64,96,128,160))
        box = (x,y,x+63,y+15)
        edit = ImageDraw.Draw(suspect)
        if kind == "strong":
            edit.rectangle(box, fill=(220,232,245))
            edit.text((x+4,y+3), "ALTERED", fill=(150,25,25))
        else:
            # Small local tonal shift, easily missed by a fixed threshold.
            crop = suspect.crop((x,y,x+64,y+16))
            crop = crop.point(lambda c: max(0,c-7))
            suspect.paste(crop,(x,y))
        ImageDraw.Draw(mask).rectangle(box, fill=255)
    quality = 72 if kind == "benign_reencode" else 92
    return reference, jpeg(suspect, quality), mask


def metrics(count):
    tp, fp, tn, fn = (count[k] for k in ("tp","fp","tn","fn"))
    precision = tp/(tp+fp) if tp+fp else 0.0
    recall = tp/(tp+fn) if tp+fn else 0.0
    return {**count, "precision":round(precision,6), "recall":round(recall,6),
            "f1":round(2*precision*recall/(precision+recall),6) if precision+recall else 0.0,
            "false_positive_rate":round(fp/(fp+tn),6) if fp+tn else 0.0}


def evaluate(output):
    methods = ("ela", "reference")
    counts = {m:{k:0 for k in ("tp","fp","tn","fn")} for m in methods}
    by_kind = {m:{} for m in methods}
    kinds = ("clean", "benign_reencode", "strong", "subtle")
    sample = None
    for kind in kinds:
        for m in methods:
            by_kind[m][kind] = {k:0 for k in ("tp","fp","tn","fn")}
        for seed in range(100,110):
            ref, suspect, mask = fixture(seed, kind)
            for m in methods:
                report, diff = analyze(suspect, ref if m == "reference" else None)
                for row in report["blocks"]:
                    actual = ImageStat.Stat(mask.crop(row["box"])).mean[0] >= 127.5
                    pred = row["flagged"]
                    key = "tp" if actual and pred else "fn" if actual else "fp" if pred else "tn"
                    counts[m][key] += 1
                    by_kind[m][kind][key] += 1
                if seed == 100 and kind == "strong":
                    output.mkdir(parents=True, exist_ok=True)
                    visualize(suspect, report["blocks"]).save(output/f"sample_{m}_overlay.png")
                    diff.point(lambda v:min(255,v*5)).save(output/f"sample_{m}_difference.png")
                    if m == "reference":
                        ref.save(output/"sample_reference.png")
                        suspect.save(output/"sample_suspect.png")
                        mask.save(output/"sample_mask.png")
    result = {"documents":40, "seeds":list(range(100,110)),
              "dimensions":list(SIZE), "block_size":16,
              "thresholds":{"ela":4,"reference":8},
              "positive_definition":"At least half of block covered by known injected edit mask",
              "aggregate":{m:metrics(c) for m,c in counts.items()},
              "by_kind":{m:{k:metrics(c) for k,c in by_kind[m].items()} for m in methods}}
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--output", type=Path, default=Path("outputs"))
    args = p.parse_args()
    print(json.dumps(evaluate(args.output), indent=2))
