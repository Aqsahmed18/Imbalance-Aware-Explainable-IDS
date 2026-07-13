import pandas as pd
import glob

from app.data.dataset_mapper import map_cicids, map_unsw, map_nslkdd
from app.data.label_mapper import normalize_label
from app.data.nslkdd_loader import load_nslkdd


def load_all_data():
    feature_rows = []
    labels = []

    # 🔥 CICIDS
    for file in glob.glob(r"D:\new2\new2\backend\app\data\raw\cicids\*.csv"):
        df = pd.read_csv(file)
        df.columns = df.columns.str.strip()
        for _, row in df.iterrows():
            feature_rows.append(map_cicids(row))
            labels.append(normalize_label(row["Label"]))

    # 🔥 UNSW
    for file in [
        r"D:\new2\new2\backend\app\data\raw\UNSW_train.csv",
        r"D:\new2\new2\backend\app\data\raw\UNSW_test.csv"
    ]:
        df = pd.read_csv(file)
        for _, row in df.iterrows():
            feature_rows.append(map_unsw(row))
            labels.append(normalize_label(row["attack_cat"]))

    # 🔥 NSL-KDD
    for file in [
        r"D:\new2\new2\backend\app\data\raw\nslkdd_train.csv",
        r"D:\new2\new2\backend\app\data\raw\nslkdd_test.csv"
    ]:
        df = load_nslkdd(file)
        for _, row in df.iterrows():
            feature_rows.append(map_nslkdd(row))
            labels.append(normalize_label(row["label"]))

    return feature_rows, labels