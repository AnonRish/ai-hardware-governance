"""Deterministic toy model weights ("toy_v1") used as the whitelisted reference model.

The image is generated from a fixed seed, stored in ``models/toy_v1/weights.bin`` and pinned by its
SHA-256 in ``models/toy_v1/manifest.json`` and in ``rtl/awic/awic_load_pkg.sv`` (the AWIC's hardwired
reference digest). ``python -m hwgov.awic.weights --write`` regenerates both files; tests assert that
all three agree, so the RTL constant can never silently drift from the whitelisted weights.
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

from hwgov.awic.model import MATRIX_ORDER, AwicConfig, WeightImage
from hwgov.sim.toolchain import repo_root

TOY_V1_SEED = 0x20261115
TOY_V1_NAME = "toy_v1"

# Value ranges chosen so the int8 datapath exercises (but does not constantly hit) saturation.
_RANGES: dict[str, tuple[int, int]] = {
    "E": (-96, 95),
    "P": (-32, 31),
    "Wq": (-20, 20),
    "Wk": (-20, 20),
    "Wv": (-20, 20),
    "Wo": (-20, 20),
    "W1": (-20, 20),
    "W2": (-20, 20),
    "Wu": (-24, 24),
}


def generate_weights(config: AwicConfig | None = None, seed: int = TOY_V1_SEED) -> WeightImage:
    """Generate a deterministic weight image for ``config`` from ``seed``."""
    cfg = config or AwicConfig()
    rng = random.Random(seed)  # noqa: S311 - reproducible toy weights, not a security use
    matrices: dict[str, tuple[tuple[int, ...], ...]] = {}
    for name in MATRIX_ORDER:
        rows, cols = cfg.shapes()[name]
        low, high = _RANGES[name]
        matrices[name] = tuple(tuple(rng.randint(low, high) for _ in range(cols)) for _ in range(rows))
    return WeightImage(cfg, matrices)


def model_dir(name: str = TOY_V1_NAME) -> Path:
    return repo_root() / "models" / name


def load_reference(name: str = TOY_V1_NAME) -> WeightImage:
    """Load the committed reference image and verify it against its manifest digest."""
    directory = model_dir(name)
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    config = AwicConfig(**manifest["config"])
    image = WeightImage.from_bytes(config, (directory / "weights.bin").read_bytes())
    if image.digest().hex() != manifest["sha256"]:
        raise ValueError(f"{name}: weights.bin does not match manifest sha256")
    return image


def sv_digest_literal(digest: bytes) -> str:
    return "256'h" + digest.hex()


def write_reference(name: str = TOY_V1_NAME) -> WeightImage:
    image = generate_weights()
    directory = model_dir(name)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "weights.bin").write_bytes(image.to_bytes())
    cfg = image.config
    manifest = {
        "name": name,
        "seed": TOY_V1_SEED,
        "sha256": image.digest().hex(),
        "image_bytes": cfg.image_bytes,
        "layout": list(MATRIX_ORDER),
        "config": {
            "vocab": cfg.vocab,
            "ctx": cfg.ctx,
            "d": cfg.d,
            "dh": cfg.dh,
            "dff": cfg.dff,
            "proj_shift": cfg.proj_shift,
            "score_shift": cfg.score_shift,
            "exp_clip": cfg.exp_clip,
        },
    }
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return image


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate / show the toy_v1 reference weights")
    parser.add_argument(
        "--write", action="store_true", help="(re)write models/toy_v1/{weights.bin,manifest.json}"
    )
    ns = parser.parse_args()
    image = write_reference() if ns.write else load_reference()
    print(sv_digest_literal(image.digest()))  # noqa: T201 - CLI output


if __name__ == "__main__":
    main()
