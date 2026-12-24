"""Avalia o pqscan nos microprojetos do BF-CBOM, com o normalizador e o gabarito deles.

git clone https://github.com/SEG-UNIBE/BF-CBOM && git -C BF-CBOM checkout f3e6dbaf9b8e835c47cf153af93b9a69a634ede5
python tests/benchmark/bf_cbom/comparar.py BF-CBOM [--motor semgrep|regex]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

AQUI = Path(__file__).parent


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("bf_cbom", type=Path)
    ap.add_argument("--motor", default="semgrep", choices=["semgrep", "regex"])
    args = ap.parse_args()
    raiz = args.bf_cbom.resolve()
    sys.path.insert(0, str(raiz))
    from analysis.groundtruth import load_ground_truth, score_records
    from analysis.normalize import load_adapter, normalize_cbom

    spec = load_adapter("pqscan", str(AQUI))
    gabarito = load_ground_truth()
    print("linguagem | encontrou | precisão | iscas | perdeu")
    for lang in ("java", "python", "go"):
        projeto = raiz / "experiments/corpus/micro" / lang
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["pqscan", "code", str(projeto), "--motor", args.motor, "--out", tmp],
                           check=True, stdout=subprocess.DEVNULL)
            cbom = json.loads((Path(tmp) / "cbom.json").read_text(encoding="utf-8"))
        for comp in cbom["components"]:
            for occ in comp["evidence"]["occurrences"]:
                occ["location"] = occ["location"].removeprefix(f"{lang}/")
        verdade = gabarito[f"micro-{lang}"]
        s = score_records(normalize_cbom(cbom, "pqscan", language=lang, spec=spec).records, verdade, "pqscan")
        print(f"{lang} | {len(s.hits_lenient)}/{s.n_assets} | {s.precision:.2f} | "
              f"{len(s.decoys_hit)}/{s.n_decoys} | {', '.join(s.missed)}")


if __name__ == "__main__":
    main()
