import argparse
import os
import sys
import pandas as pd
import datetime
# Add backend to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.ml.data_loader import load_all_datasets, normalize_labels
from app.ml.train_pipeline import run_pipeline


def main():
    parser = argparse.ArgumentParser(description="Train Multi-Dataset NIDS Model")
    parser.add_argument("--mode", choices=["binary", "multiclass"], default="multiclass")
    parser.add_argument("--output-dir", type=str, default="models")
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--val-size", type=float, default=0.1)

    args = parser.parse_args()

    # ✅ Load all datasets
    print("🔥 Loading all datasets...")
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    DATA_PATH = os.path.join(BASE_DIR,"app", "data", "raw")
    print("📂 Looking for datasets in:", DATA_PATH)
    print("📂 Files found:", os.listdir(DATA_PATH) if os.path.exists(DATA_PATH) else "Folder not found")
    feature_rows, labels = load_all_datasets(DATA_PATH)

    # ✅ Normalize labels
    #print("🔥 Normalizing labels...")
    # df = normalize_labels(df, mode="multiclass")
    """if 'attack_cat' in df.columns:
        df.drop(columns=['attack_cat'], inplace=True)
    print("🔥 UNIQUE LABELS:", df['label'].unique())
    print("🔥 FINAL LABELS:", df['label'].value_counts())"""
    #from collections import Counter
    #print("🔥 Label distribution:", Counter(df['label']))
    # ✅ Remove missing values
    #df.fillna(0, inplace=True)

    # ✅ One-hot encoding (for categorical features)
   # Separate label first
    
# Apply encoding ONLY on features
    """   
    X = df.drop(columns=['label'])
    print("Categorical columns:")
    print(X.select_dtypes(include=['object']).columns)
    feature_rows = X.to_dict(orient="records")
    y = df['label']
"""
    X = pd.DataFrame(feature_rows)
    y = pd.Series(labels)
    print("Categorical columns:")
    print(X.select_dtypes(include=['object']).columns)
    from sklearn.preprocessing import LabelEncoder

# Encode categorical columns
    for col in X.select_dtypes(include=['object']).columns:
        le = LabelEncoder()
        X[col] = le.fit_transform(X[col].astype(str))

    print("Type:", type(X))
    print("Shape:", X.shape)
    import json

    

    with open("models/feature_columns.json", "w") as f:
        json.dump(list(X.columns), f)

    print("✅ Feature columns saved ")
    feature_rows = X.to_dict(orient="records")   
    
    labels = y.tolist()
    print(f"✅ Total samples: {len(X)}")
    print(f"Total features: {X.shape[1]}")  
    
    
    
    # ✅ Train model
    results = run_pipeline(
        feature_rows,
        labels,
        output_dir=args.output_dir,
        test_size=args.test_size,
        val_size=args.val_size,
        save_model=True,
    )
    
   

    import json

    history_path = "models/training_history.json"

    record = {
    "timestamp": str(datetime.datetime.now()),
    "mode": args.mode,
    "samples": len(X),
    "features": X.shape[1],
    "label_distribution": dict(pd.Series(y).value_counts()),
    "metrics": results["models"][results["best_model"]]["test"]
}

# Load existing history
    if os.path.exists(history_path):
        try:
            with open(history_path,"r") as f:
                history = json.load(f)
        except:
            history = []
    else:
        history = []

# Append new run

    def convert_types(obj):
        if isinstance(obj, dict):
            return {k: convert_types(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [convert_types(v) for v in obj]
        elif hasattr(obj, "item"):  # numpy types
            return obj.item()
        else:
            return obj
    record = convert_types(record)    
    history.append(record)

# Save back
    with open(history_path, "w") as f:
        json.dump(history, f, indent=4)
    print(f"📁 Training history saved to {history_path}")

    
    # ✅ Print results
    print("\n--- Test set metrics ---")
    best_model = results["best_model"]
    t = results["models"][best_model]["test"]
    print(f"Accuracy:  {t['accuracy']:.4f}")
    print(f"Precision: {t['precision']:.4f}")
    print(f"Recall:    {t['recall']:.4f}")
    print(f"F1:        {t['f1']:.4f}")
    # ✅ Prepare metrics for dashboard
    cm = t["confusion_matrix"]

# Extract values
    import numpy as np

    cm = np.array(t["confusion_matrix"])

# ✅ Per-class FN and TP
    fn = cm.sum(axis=1) - np.diag(cm)
    tp = np.diag(cm)

# ✅ Avoid division by zero
    fnr_per_class = np.divide(fn, (fn + tp), where=(fn + tp) != 0)

# ✅ Final FNR (macro average)
    fnr = float(np.mean(fnr_per_class))

    model_metrics = {
    "model_f1": float(t["f1"]),
    "model_recall": float(t["recall"]),
    "model_fnr": fnr,  # ✅ NEW
    "confusion_matrix": t.get("binary_confusion_matrix", [[0,0],[0,0]])
}

# Save separately for API use
    with open("models/latest_metrics.json", "w") as f:
        json.dump(model_metrics, f, indent=4)

    print("✅ Dashboard metrics saved to models/latest_metrics.json")
    print("\nConfusion matrix (labels):", t["labels"])
    for row in t["confusion_matrix"]:
        print(row)

    print("\nClassification report:\n", t["classification_report"])
    print("Model saved to:", results.get("model_path"))



# Create record

if __name__ == "__main__":
    main()