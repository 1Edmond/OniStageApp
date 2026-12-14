from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.multiclass import OneVsRestClassifier
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import MultiLabelBinarizer

ALL_SIGN_IDS: tuple[str, ...] = (
    "false_urgency",
    "code_or_password_request",
    "suspicious_link",
    "unrealistic_reward",
    "authority_impersonation",
    "friend_in_trouble",
    "payment_or_card_request",
    "secrecy_pressure",
    "emotional_manipulation",
    "personal_data_harvesting",
    "channel_switch",
    "too_good_job_or_task",
)

_DEFAULT_DATASET_PATH = Path(__file__).parent / "dataset.json"
_DEFAULT_OUTPUT_PATH = Path(__file__).parent / "model.joblib"


def build_pipeline() -> Pipeline:
    """Build the untrained bilingual TF-IDF + OneVsRest classifier pipeline."""
    features = FeatureUnion(
        [
            ("word", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=1)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1)),
        ]
    )
    classifier = OneVsRestClassifier(
        LogisticRegression(max_iter=1000, class_weight="balanced")
    )
    return Pipeline([("features", features), ("classifier", classifier)])


def _load_dataset(dataset_path: Path) -> tuple[list[str], list[list[str]]]:
    """Load and validate bilingual training examples from a JSON array."""
    raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"Dataset must be a non-empty JSON list: {dataset_path}")

    valid_ids = set(ALL_SIGN_IDS)
    texts: list[str] = []
    labels: list[list[str]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise TypeError(f"Dataset entry {idx} must be an object")
        text = item.get("text")
        item_labels = item.get("labels", [])
        if not isinstance(text, str) or not text.strip():
            raise ValueError(f"Dataset entry {idx} has empty or invalid text")
        if not isinstance(item_labels, list) or any(
            lbl not in valid_ids for lbl in item_labels
        ):
            raise ValueError(f"Dataset entry {idx} has unknown labels: {item_labels}")
        texts.append(text)
        labels.append(list(item_labels))
    return texts, labels


def train_and_save_model(
    dataset_path: Path | None = None,
    output_path: Path | None = None,
) -> Path:
    """Train the local bilingual TF-IDF + LogisticRegression classifier and save it to disk."""
    src_path = dataset_path or _DEFAULT_DATASET_PATH
    dst_path = output_path or _DEFAULT_OUTPUT_PATH

    texts, labels = _load_dataset(src_path)
    binarizer = MultiLabelBinarizer(classes=list(ALL_SIGN_IDS))
    y = binarizer.fit_transform(labels)

    pipeline = build_pipeline()
    pipeline.fit(texts, y)

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "classes": list(ALL_SIGN_IDS)}, dst_path)
    return dst_path


def main() -> None:
    """CLI entrypoint for training and saving the local ML model."""
    parser = argparse.ArgumentParser(
        description="Train the local Scam Guard TF-IDF + LogisticRegression model."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=None,
        help="Optional path to training dataset JSON.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output path for the trained .joblib file.",
    )
    args = parser.parse_args()
    saved_path = train_and_save_model(dataset_path=args.dataset, output_path=args.output)
    print(f"Trained ML model saved to {saved_path}")


if __name__ == "__main__":
    main()
