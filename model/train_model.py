"""
model/train_model.py – ML Training Pipeline (v2)
Safe Click Scanner | Quantum Defenders

Trains four classifiers on TF-IDF URL features, prints a full comparison
table with Accuracy / Precision / Recall / F1-Score, saves the best model,
and writes detailed metadata JSON for the dashboard.

Usage:
    python model/train_model.py
"""

import os
import sys
import json
import time

# ── Allow imports from project root ───────────────────────────────────────────
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.tree import DecisionTreeClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix,
)

from config import config
from utils.logger import setup_logger
from dataset.generate_dataset import generate_dataset

log = setup_logger("train_model", str(config.LOG_FILE))

# ─── Label Map ────────────────────────────────────────────────────────────────
LABEL_MAP = {0: "safe", 1: "phishing", 2: "suspicious", 3: "malware"}
LABEL_NAMES = list(LABEL_MAP.values())


# ─── Dataset ──────────────────────────────────────────────────────────────────

def load_and_clean_dataset() -> pd.DataFrame:
    """
    Load the CSV dataset (auto-generating it if absent) and apply
    preprocessing: drop nulls, duplicates, and validate labels.

    Returns:
        Cleaned DataFrame with columns [url, label].
    """
    if not os.path.exists(str(config.DATASET_PATH)):
        log.info("Dataset not found — auto-generating synthetic dataset …")
        generate_dataset(str(config.DATASET_PATH))

    df = pd.read_csv(str(config.DATASET_PATH))
    log.info("Raw dataset: %d rows", len(df))

    # ── Clean ──────────────────────────────────────────────────────────────
    df.dropna(subset=["url", "label"], inplace=True)
    df["url"]   = df["url"].astype(str).str.strip()
    df["label"] = pd.to_numeric(df["label"], errors="coerce").astype("Int64")
    df.dropna(subset=["label"], inplace=True)
    df["label"] = df["label"].astype(int)

    # Remove duplicate URLs (keep first occurrence)
    before = len(df)
    df.drop_duplicates(subset=["url"], keep="first", inplace=True)
    log.info("Removed %d duplicate URLs", before - len(df))

    # Validate label range
    valid_labels = set(LABEL_MAP.keys())
    df = df[df["label"].isin(valid_labels)]
    df.reset_index(drop=True, inplace=True)

    log.info("Cleaned dataset: %d rows  |  Label distribution:\n%s",
             len(df), df["label"].value_counts().to_string())
    return df


# ─── Training Pipeline ────────────────────────────────────────────────────────

def train_and_evaluate() -> None:
    """
    Full ML training pipeline:

    1. Load & clean dataset.
    2. TF-IDF vectorisation (character n-grams 2–4).
    3. Train four classifiers.
    4. Evaluate with Accuracy, Precision, Recall, F1, Confusion Matrix.
    5. Select and save best model + vectorizer via Joblib.
    6. Write model_meta.json for dashboard display.
    """
    # ── 1. Data ───────────────────────────────────────────────────────────
    df = load_and_clean_dataset()
    X  = df["url"].values
    y  = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size    = 0.20,
        random_state = 42,
        stratify     = y,
    )
    log.info("Train: %d | Test: %d", len(X_train), len(X_test))

    # ── 2. TF-IDF Vectorizer ──────────────────────────────────────────────
    vectorizer = TfidfVectorizer(
        analyzer     = "char_wb",   # Character n-grams within word boundaries
        ngram_range  = (2, 4),
        max_features = 15_000,      # Increased from 10k for better coverage
        sublinear_tf = True,        # Apply log(1 + tf) to reduce outlier weight
        min_df       = 2,           # Ignore very rare n-grams
        strip_accents = "unicode",
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec  = vectorizer.transform(X_test)
    log.info("Vectorizer fitted — vocabulary size: %d", len(vectorizer.vocabulary_))

    # ── 3. Model Definitions ──────────────────────────────────────────────
    models: dict = {
        "Random Forest": RandomForestClassifier(
            n_estimators    = 300,
            max_depth       = None,
            min_samples_split = 2,
            max_features    = "sqrt",
            random_state    = 42,
            n_jobs          = -1,
            class_weight    = "balanced",
        ),
        "Logistic Regression": LogisticRegression(
            max_iter     = 2000,
            C            = 5.0,
            solver       = "lbfgs",
            random_state = 42,
            n_jobs       = -1,
        ),
        "Naive Bayes": MultinomialNB(alpha=0.05),
        "Decision Tree": DecisionTreeClassifier(
            max_depth       = 20,
            min_samples_split = 3,
            random_state    = 42,
            class_weight    = "balanced",
        ),
    }

    # ── 4. Train & Evaluate ───────────────────────────────────────────────
    results: dict[str, dict] = {}
    best_name:  str | None = None
    best_score: float      = 0.0
    best_model             = None

    separator = "=" * 72
    print(f"\n{separator}")
    print("  SAFE CLICK SCANNER - MODEL TRAINING & COMPARISON")
    print(separator)

    for name, clf in models.items():
        t0    = time.time()
        clf.fit(X_train_vec, y_train)
        elapsed = time.time() - t0

        y_pred = clf.predict(X_test_vec)

        acc  = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
        rec  = recall_score(y_test, y_pred, average="weighted", zero_division=0)
        f1   = f1_score(y_test, y_pred, average="weighted", zero_division=0)
        cm   = confusion_matrix(y_test, y_pred).tolist()

        results[name] = {
            "accuracy":  round(acc  * 100, 2),
            "precision": round(prec * 100, 2),
            "recall":    round(rec  * 100, 2),
            "f1_score":  round(f1   * 100, 2),
            "train_time_s": round(elapsed, 3),
            "confusion_matrix": cm,
        }

        print(f"\n[*] {name}  (trained in {elapsed:.2f}s)")
        print(f"  Accuracy : {acc  * 100:.2f}%")
        print(f"  Precision: {prec * 100:.2f}%")
        print(f"  Recall   : {rec  * 100:.2f}%")
        print(f"  F1 Score : {f1   * 100:.2f}%")
        print(classification_report(
            y_test, y_pred,
            target_names = LABEL_NAMES,
            digits       = 4,
        ))

        if acc > best_score:
            best_score = acc
            best_name  = name
            best_model = clf

        log.info(
            "%s - Acc=%.2f%% Pre=%.2f%% Rec=%.2f%% F1=%.2f%%",
            name, acc*100, prec*100, rec*100, f1*100,
        )

    print(separator)
    print(f"\n[*] Best Model -> {best_name}  ({best_score * 100:.2f}% accuracy)")
    print(separator + "\n")

    # ── 5. Save Artefacts ─────────────────────────────────────────────────
    os.makedirs(str(config.MODEL_DIR), exist_ok=True)
    joblib.dump(best_model, str(config.MODEL_PATH),      compress=3)
    joblib.dump(vectorizer, str(config.VECTORIZER_PATH), compress=3)

    # ── 6. Write Metadata ─────────────────────────────────────────────────
    meta = {
        "best_model":     best_name,
        "accuracy":       results[best_name]["accuracy"],
        "precision":      results[best_name]["precision"],
        "recall":         results[best_name]["recall"],
        "f1_score":       results[best_name]["f1_score"],
        "comparisons":    {k: v["accuracy"] for k, v in results.items()},
        "all_metrics":    results,
        "vocabulary_size": len(vectorizer.vocabulary_),
        "ngram_range":    list(vectorizer.ngram_range),
        "max_features":   int(vectorizer.max_features),
        "train_size":     int(len(X_train)),
        "test_size":      int(len(X_test)),
        "label_map":      LABEL_MAP,
        "trained_at":     __import__("datetime").datetime.utcnow().isoformat() + "Z",
    }

    meta_path = str(config.MODEL_META_PATH)
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    log.info("Model      -> %s", config.MODEL_PATH)
    log.info("Vectorizer -> %s", config.VECTORIZER_PATH)
    log.info("Metadata   -> %s", meta_path)
    print("[+] Training complete - model is ready to serve predictions.")


if __name__ == "__main__":
    train_and_evaluate()
