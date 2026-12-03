# ACRE — adversarial-attack detection for IoT intrusion detection

Final-year project: an evaluation and extension of the AAD framework (Verma et al., *A Secure
Adversarial Attack Detector Framework for Monitoring Network Intrusion in IoT Environment*,
IEEE TCE 71(4), 2025, DOI [10.1109/TCE.2025.3614806](https://doi.org/10.1109/TCE.2025.3614806)).

The work is in two separate folders. Neither imports the other; they share only the Python
environment (`.venv/`, `requirements.txt`). Read [`START-HERE.md`](START-HERE.md) first.

| Folder | What it holds |
| --- | --- |
| [`aad/`](aad/README.md) | **The AAD work.** AAD reproduced and extended on CICIoT2023 (milestones M0–M4: data pipeline, MLP/CNN/LSTM baselines, validator, ART and realizable attacks), and the archived CSE-CIC-IDS2018 reproduction in [`aad/archive/cicids2018/`](aad/archive/cicids2018/README.md). Package `aad`, scripts `01`–`07`. |
| [`acre/`](acre/README.md) | **The ACRE work.** The multi-view detector ladder on the Gotham 2025 dataset (LightGBM on flow statistics, a Transformer on packet sequences, a GNN on host behaviour; conformal and learned fusion), and every attack on it: ART in feature space, the black-box packet sweep, tier 1 and tier 2 packet attacks, and cover traffic. Package `acre`, scripts `10`–`37`. |

| Path | Contents |
| --- | --- |
| [`aad/docs/ciciot2023-implementation-plan.md`](aad/docs/ciciot2023-implementation-plan.md) | the CICIoT2023 M0–M8 plan |
| [`acre/docs/gotham-progress.md`](acre/docs/gotham-progress.md) | the Gotham progress record |
| [`acre/REPLICATE.md`](acre/REPLICATE.md) | how to rerun each Gotham result |
| `requirements.txt` | pinned Python 3.10 / TensorFlow 2.13 environment |

Data, trained weights and generated examples are not in version control; each folder's README
explains how to download its dataset and regenerate everything.

The project's earlier history (the IDS2018 reproduction, phases 1–4) is in
[github.com/Ayan-Subhan/aad](https://github.com/Ayan-Subhan/aad).
