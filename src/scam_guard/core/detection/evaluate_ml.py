from __future__ import annotations

import argparse
import json
from pathlib import Path

from sklearn.metrics import accuracy_score, f1_score, precision_recall_fscore_support
from sklearn.model_selection import KFold
from sklearn.preprocessing import MultiLabelBinarizer

from scam_guard.core.detection.train_ml import (
    _DEFAULT_DATASET_PATH,
    ALL_SIGN_IDS,
    _load_dataset,
    build_pipeline,
)


def _cross_val_predict(
    texts: list[str],
    y: list[list[int]],
    folds: int,
) -> list[list[int]]:
    """Return out-of-fold multilabel predictions so metrics reflect unseen data."""
    predictions: list[list[int] | None] = [None] * len(texts)
    kfold = KFold(n_splits=folds, shuffle=True, random_state=42)
    for train_idx, test_idx in kfold.split(texts):
        pipeline = build_pipeline()
        pipeline.fit([texts[i] for i in train_idx], [y[i] for i in train_idx])
        fold_pred = pipeline.predict([texts[i] for i in test_idx])
        for row, idx in enumerate(test_idx):
            predictions[idx] = [int(v) for v in fold_pred[row]]
    return [pred if pred is not None else [0] * len(ALL_SIGN_IDS) for pred in predictions]


def evaluate_model(
    dataset_path: Path | None = None,
    folds: int = 5,
) -> dict[str, object]:
    """Evaluate the local ML pipeline with out-of-fold predictions and return metrics."""
    src_path = dataset_path or _DEFAULT_DATASET_PATH
    texts, labels = _load_dataset(src_path)

    binarizer = MultiLabelBinarizer(classes=list(ALL_SIGN_IDS))
    y_true = binarizer.fit_transform(labels)
    y_pred = _cross_val_predict(texts, [list(row) for row in y_true], folds)

    precision, recall, f1, _support = precision_recall_fscore_support(
        y_true,
        y_pred,
        average=None,
        zero_division=0,
    )
    per_sign = {
        sign_id: {
            "precision": float(precision[idx]),
            "recall": float(recall[idx]),
            "f1": float(f1[idx]),
        }
        for idx, sign_id in enumerate(ALL_SIGN_IDS)
    }

    return {
        "per_sign": per_sign,
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "micro_f1": float(f1_score(y_true, y_pred, average="micro", zero_division=0)),
        "subset_accuracy": float(accuracy_score(y_true, y_pred)),
        "num_examples": len(texts),
        "folds": folds,
    }


def main() -> None:
    """CLI entrypoint printing the out-of-fold ML evaluation report as JSON."""
    parser = argparse.ArgumentParser(
        description="Evaluate the Scam Guard local ML model with cross-validation."
    )
    parser.add_argument("--dataset", type=Path, default=None)
    parser.add_argument("--folds", type=int, default=5)
    args = parser.parse_args()
    report = evaluate_model(dataset_path=args.dataset, folds=args.folds)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
