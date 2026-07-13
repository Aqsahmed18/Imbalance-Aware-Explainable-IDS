"""
Model training, validation, and testing pipeline.

Trains a classifier on CICIDS/UNSW-style data, computes metrics
(accuracy, precision, recall, F1, confusion matrix), and saves the model.
"""
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from imblearn.over_sampling import SMOTE
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from app.data.load_all_datasets import load_all_data
from imblearn.combine import SMOTETomek
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from xgboost import XGBClassifier
from app.core.logging import get_logger
from app.data.features import FEATURE_NAMES, features_to_vector
from app.ml.attack_categories import ATTACK_LABELS

logger = get_logger(__name__)


"""
def load_training_data(
    feature_rows: List[Dict[str, float]],
    labels: List[str],
    test_size: float = 0.2,
    val_size: float = 0.1,
    random_state: int = 42,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, LabelEncoder]:
    """
    #Build X, y from feature dicts and labels; split into train/val/test.

   # Returns:
    #    X_train, X_val, X_test, y_train, y_val, y_test, label_encoder
"""
    import pandas as pd

    X = pd.DataFrame(feature_rows).values
    y = np.array(labels)
    le = LabelEncoder()
    y = le.fit_transform(labels)
        # 🔥 CLEAN DATA (REMOVE NaN / INF)
    import numpy as np
    X = np.nan_to_num(X)
    X_rest, X_test, y_rest, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    val_ratio = val_size / (1 - test_size)
    X_train, X_val, y_train, y_val = train_test_split(
        X_rest, y_rest, test_size=val_ratio, random_state=random_state, stratify=y_rest
    )
   # smote = SMOTE(random_state=42)
    
    smote_rus = SMOTETomek(random_state=42)
    print("Before SMOTE:", np.bincount(y_train))
    X_rest, y_rest = smote_rus.fit_resample(X_rest, y_rest)
   # X_train, y_train = smote.fit_resample(X_train, y_train)
    print("After SMOTE:", np.bincount(y_train))
    print("✅ TRAINING SHAPE:", X.shape)
    return X_train, X_val, X_test, y_train, y_val, y_test, le 
"""
def load_training_data(
    feature_rows,
    labels,
    test_size=0.2,
    val_size=0.1,
    random_state=42,
):
    import pandas as pd
    import numpy as np
    from sklearn.model_selection import train_test_split
    from sklearn.preprocessing import LabelEncoder
    from imblearn.combine import SMOTETomek

    # 🔥 Handle Categorical and Mixed-type data properly first
    df = pd.DataFrame(feature_rows)
    df.fillna(0, inplace=True)
            
    # Convert to pure float array
    X = df.values.astype(float)
    y_raw = np.array(labels)

    # 🚨 GROUP EXTREMELY RARE CLASSES INTO 'other'
    # Prevents SMOTE k-neighbor crashing AND avoids cutting gaps in LabelEncoder sequences for XGBoost
    unique_classes, counts = np.unique(y_raw, return_counts=True)
    rare_classes = unique_classes[counts < 10]
    for rare in rare_classes:
        y_raw[y_raw == rare] = "other"

    # 🔥 Encode label target globally to ensure continuity (0 to N-1)
    le = LabelEncoder()
    y = le.fit_transform(y_raw)

    # 🔥 CLEAN DATA
    X = np.nan_to_num(X)
    
    # 🥇 STEP 1: TRAIN-TEST SPLIT
    X_rest, X_test, y_rest, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )

    # 🥇 STEP 2: APPLY RUS + SMOTE WITH BALANCED CAPS
    from imblearn.over_sampling import SMOTE
    from imblearn.under_sampling import RandomUnderSampler

    y_train_original = y_rest.copy()
    print("Before SMOTE:", Counter(y_train_original.tolist()))
    class_counts = np.bincount(y_rest)
    print("Before Balancing:", class_counts)

    # 1. Undersample massive majority classes so memory doesn't explode
    rus_strategy = {c: min(count, 150000) for c, count in enumerate(class_counts) if count > 0}
    rus = RandomUnderSampler(random_state=42, sampling_strategy=rus_strategy)
    X_rest, y_rest = rus.fit_resample(X_rest, y_rest)

    # 2. SMOTE minority classes up to a reasonable cap (prevents 109 million arrays)
    class_counts = np.bincount(y_rest)
    smote_strategy = {}
    for c, count in enumerate(class_counts):
        if count == 0: continue
        # Cap oversampling at 50k, but heavily restrict overinflating tiny classes (max 100x multiplier)
        target = min(50000, count * 100)
        smote_strategy[c] = max(target, count)

    smote = SMOTE(random_state=42, k_neighbors=5, sampling_strategy=smote_strategy)
    X_rest, y_rest = smote.fit_resample(X_rest, y_rest)
    print("After SMOTE:", Counter(y_rest.tolist()))
    print("After Balancing:", np.bincount(y_rest))

    # 🥇 STEP 3: SPLIT TRAIN → TRAIN + VALIDATION
    val_ratio = val_size / (1 - test_size)

    X_train, X_val, y_train, y_val = train_test_split(
        X_rest, y_rest, test_size=val_ratio,
        random_state=random_state, stratify=y_rest
    )

    print("✅ TRAIN SHAPE:", X_train.shape)

    return X_train, X_val, X_test, y_train, y_val, y_test, le

def train_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    **kwargs: Any,
) -> RandomForestClassifier:
    """
    Train a RandomForest classifier. kwargs passed to RandomForestClassifier.
    """
    default = dict(n_estimators=200, max_depth=20,class_weight="balanced", random_state=42, n_jobs=-1)
    default.update(kwargs)
    clf = RandomForestClassifier(**default)
    clf.fit(X_train, y_train)
    return clf


def evaluate(
    model,
    X: np.ndarray,
    y_true: np.ndarray,
    label_encoder: LabelEncoder,
) -> Dict[str, Any]:
    """
    Compute accuracy, precision, recall, F1, and confusion matrix.
    """
    # Predict in batches to prevent MemoryError
    batch_size = 100000
    y_pred = np.empty(X.shape[0], dtype=y_true.dtype)
    for i in range(0, X.shape[0], batch_size):
        y_pred[i:i+batch_size] = model.predict(X[i:i+batch_size])
        
    # Handle binary/multiclass
    average = "weighted" if len(np.unique(y_true)) > 2 else "binary"
    print("\n🔥 Detailed Classification Report:")
    
    # 🚨 Identify dynamically which classes still exist after minority filtering
    unique_labels = np.unique(np.concatenate([y_true, y_pred]))
    active_target_names = [label_encoder.classes_[i] for i in unique_labels]
    
    report_text = classification_report(
        y_true,
        y_pred,
        labels=unique_labels,
        target_names=active_target_names,
        zero_division=0
    )
    print(report_text)
    report_dict = classification_report(
        y_true,
        y_pred,
        labels=unique_labels,
        target_names=active_target_names,
        zero_division=0,
        output_dict=True,
    )
    per_class_recall = {
        class_name: float(class_metrics.get("recall", 0.0))
        for class_name, class_metrics in report_dict.items()
        if class_name not in ("accuracy", "macro avg", "weighted avg")
    }
    print("Recall per class:", per_class_recall)
    focused_recall = {}
    for target in ("R2L", "U2R"):
        key = next((k for k in per_class_recall.keys() if k.lower() == target.lower()), None)
        focused_recall[target] = per_class_recall.get(key, 0.0) if key else 0.0
    print("Focused recall (R2L, U2R):", focused_recall)
    
    # 🚨 Collapse 56x56 to Binary 2x2 for clean Dashboard rendering
    normal_indices = [i for i, c in enumerate(label_encoder.classes_) if c.lower() in ("normal", "benign")]
    if normal_indices:
        normal_idx = normal_indices[0]
        y_true_bin = (y_true != normal_idx).astype(int)
        y_pred_bin = (y_pred != normal_idx).astype(int)
        binary_cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).tolist()
    else:
        # Fallback if no normal cluster strictly identified
        binary_cm = [[int(np.sum((y_true == 0) & (y_pred == 0))), int(np.sum((y_true == 0) & (y_pred != 0)))],
                     [int(np.sum((y_true != 0) & (y_pred == 0))), int(np.sum((y_true != 0) & (y_pred != 0)))]]

    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, average=average, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, average=average, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, average=average, zero_division=0)),
        "f1_weighted": float(f1_score(y_true, y_pred, average="weighted", zero_division=0)),
        "f1_macro": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "per_class_recall": per_class_recall,
        "focused_recall": focused_recall,
        "minority_recall": float(np.mean(list(focused_recall.values()))) if focused_recall else 0.0,
        "confusion_matrix": confusion_matrix(y_true, y_pred).tolist(),
        "binary_confusion_matrix": binary_cm,
        "labels": list(label_encoder.classes_),
        "classification_report": report_text,
    }


def run_pipeline(
    feature_rows: List[Dict[str, float]],
    labels: List[str],
    output_dir: str = "models",
    test_size: float = 0.2,
    val_size: float = 0.1,
    save_model: bool = True,
) -> Dict[str, Any]:
    """
    Full pipeline: split data, train, validate, test, save model and metrics.

    Returns dict with train/val/test metrics and paths.
    """
    feature_rows, labels = load_all_data()
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    X_train, X_val, X_test, y_train, y_val, y_test, le = load_training_data(
        feature_rows, labels, test_size=test_size, val_size=val_size
    )

#    model = train_model(X_train, y_train)
 #   train_metrics = evaluate(model, X_train, y_train, le)
  #  val_metrics = evaluate(model, X_val, y_val, le)
   # test_metrics = evaluate(model, X_test, y_test, le)
    
    models = {
    "XGBoost": XGBClassifier(
        n_estimators=100,              # Lowered from 300
        max_depth=6,                   # Lowered from 10
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="mlogloss",
        tree_method="hist",            # Extremely fast histogram tree building (10x-50x speedup)
        n_jobs=-1,                     # Use all CPU cores for training
        random_state=42
    )
    }

    all_results = {}
    best_model = None
    best_model_name = None
    best_f1 = 0
    
    for name, model in models.items():
        print(f"\n🚀 Training {name}...")

        model.fit(X_train, y_train)

        train_metrics = evaluate(model, X_train, y_train, le)
        val_metrics = evaluate(model, X_val, y_val, le)
        test_metrics = evaluate(model, X_test, y_test, le)

        all_results[name] = {
        "train": train_metrics,
        "validation": val_metrics,
        "test": test_metrics
    }

    # Select best model based on validation F1
        if val_metrics["f1"] >= best_f1:
            best_f1 = val_metrics["f1"]
            best_model = model
            best_model_name = name

    # [NEW SHAP EXPLAINABILITY REQUIREMENT]
    if best_model is not None:
        import shap
        import numpy as np
        print("\n🧠 Computing Global Explainability with SHAP...")
        try:
            # We explicitly sample 1000 objects to maintain O(n) real-time pipeline integrity.
            explainer = shap.Explainer(best_model)
            shap_values = explainer(X_train[:1000])
            
            # SHAP returns a matrix per row, so we collapse columns into magnitude means.
            # Handle standard flat array shapes across xgboost and shap versions dynamically
            val_matrix = shap_values.values if hasattr(shap_values, "values") else shap_values
            
            # Certain models might return 3D arrays for multiclass probabilities (shap values [samples, features, classes])
            if len(val_matrix.shape) == 3:
                val_matrix = np.abs(val_matrix).max(axis=2) # Collapse classes into highest-activation per-feature
            
            global_importance = np.abs(val_matrix).mean(axis=0)
            
            feature_importance = {name: float(imp) for name, imp in zip(FEATURE_NAMES, global_importance)}
            
            with open(os.path.join(output_dir, "global_feature_importance.json"), "w") as f:
                json.dump(feature_importance, f, indent=4)
            print("✅ Global explainability saved to models/global_feature_importance.json")
        except Exception as e:
            print(f"⚠️ SHAP Global Feature extraction failed inherently returning standard weights: {e}")

    with open(os.path.join(output_dir, "model_comparison.json"), "w") as f:
        json.dump(all_results, f, indent=4)
        
    results = {
    "models": all_results,
    "best_model": best_model_name,
    "feature_order": FEATURE_NAMES
}
    if best_model_name and best_model_name in all_results:
        results["train"] = all_results[best_model_name]["train"]
        results["validation"] = all_results[best_model_name]["validation"]
        results["test"] = all_results[best_model_name]["test"]
    
    if save_model:
        import joblib
        import datetime
        
        joblib.dump(le.classes_, "models/classes.npy")
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        model_path = os.path.join(output_dir, f"detector_{timestamp}.joblib")
        joblib.dump({
    "model": best_model,
    "label_encoder": le,
    "feature_names": FEATURE_NAMES
}, model_path)
        print("\n✅ BEST MODEL:", best_model_name)
        print("🔥 BEST F1:", best_f1)
        results["model_path"] = model_path
        if best_model_name == "RandomForest":
            print("⚡ Fast and stable model selected")
        else:
            print("🔥 Advanced boosting model selected")
        logger.info("Model saved to %s", model_path)

    return results
