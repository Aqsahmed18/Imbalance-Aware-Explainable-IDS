import pandas as pd
import os

# ---------- CICIDS ----------
def load_cicids(path):
    df = pd.read_csv(path)

    # Clean column names
    df.columns = df.columns.str.strip()

    # Fix label column
    if 'Label' in df.columns:
        df.rename(columns={'Label': 'label'}, inplace=True)

    return df

# ---------- UNSW ----------
def load_unsw(path):
    df = pd.read_csv(path)

    # UNSW label column is usually 'label'
    if 'label' not in df.columns:
        raise ValueError("UNSW dataset missing 'label' column")

    return df


# ---------- NSL-KDD ----------
def load_nsl_kdd(path):
    columns = [
        "duration","protocol_type","service","flag","src_bytes","dst_bytes",
        "land","wrong_fragment","urgent","hot","num_failed_logins","logged_in",
        "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
        "num_shells","num_access_files","num_outbound_cmds","is_host_login",
        "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
        "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
        "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
        "dst_host_same_srv_rate","dst_host_diff_srv_rate",
        "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
        "dst_host_serror_rate","dst_host_srv_serror_rate",
        "dst_host_rerror_rate","dst_host_srv_rerror_rate","label","difficulty"
    ]

    df = pd.read_csv(path, names=columns)

    # Drop difficulty column
    df.drop(columns=["difficulty"], inplace=True)

    return df


# ---------- MASTER LOADER ----------
def load_all_datasets(base_path="data/raw"):
    import glob
    from app.data.dataset_mapper import map_cicids, map_unsw, map_nslkdd
    from app.data.label_mapper import normalize_label
    from app.data.nslkdd_loader import load_nslkdd

    feature_rows = []
    labels = []

    print("🔥 Loading all datasets...")

    # ---------------- CICIDS ----------------
    cicids_path = os.path.join(base_path, "cicids", "*.csv")
    cicids_files = glob.glob(cicids_path)

    for file in cicids_files:
        print(f"📥 CICIDS: {os.path.basename(file)}")
        df = pd.read_csv(file)
        df.columns = df.columns.str.strip()

        for _, row in df.iterrows():
            feature_rows.append(map_cicids(row))
            labels.append(normalize_label(row.get("Label", "normal")))

    # ---------------- UNSW ----------------
    unsw_files = [
        os.path.join(base_path, "UNSW_train.csv"),
        os.path.join(base_path, "UNSW_test.csv")
    ]

    for file in unsw_files:
        if os.path.exists(file):
            print(f"📥 UNSW: {os.path.basename(file)}")
            df = pd.read_csv(file)

            for _, row in df.iterrows():
                feature_rows.append(map_unsw(row))
                labels.append(normalize_label(row.get("attack_cat", "normal")))

    # ---------------- NSL-KDD ----------------
    nsl_files = [
        os.path.join(base_path, "nslkdd_train.csv"),
        os.path.join(base_path, "nslkdd_test.csv")
    ]

    for file in nsl_files:
        if os.path.exists(file):
            print(f"📥 NSL-KDD: {os.path.basename(file)}")
            df = load_nslkdd(file)

            for _, row in df.iterrows():
                feature_rows.append(map_nslkdd(row))
                labels.append(normalize_label(row.get("label", "normal")))

    if len(feature_rows) == 0:
        raise ValueError("❌ No data loaded!")

    print("✅ Total samples:", len(feature_rows))
    print("Sample row:", feature_rows[0])
    print("Label sample:", labels[:5])
    return feature_rows, labels   

def normalize_labels(df, mode="multiclass"):
    df['label'] = df['label'].astype(str).str.lower().str.strip()

    def map_attack(label):
        label = str(label).lower().strip()

        # ---------- NORMAL ----------
        if label in ["normal", "benign", "0"]:
            return "normal"

        # ---------- DOS ----------
        if label in [
            "neptune", "smurf", "teardrop", "pod", "back", "land",
            "apache2", "udpstorm", "processtable"
        ]:
            return "dos"

        # ---------- PROBE ----------
        if label in [
            "ipsweep", "portsweep", "nmap", "satan", "mscan", "saint"
        ]:
            return "probe"

        # ---------- R2L ----------
        if label in [
            "ftp_write", "guess_passwd", "warezclient",
            "warezmaster", "imap", "phf", "multihop", "spy"
        ]:
            return "r2l"

        # ---------- U2R ----------
        if label in [
            "buffer_overflow", "rootkit", "loadmodule",
            "perl", "sqlattack", "xterm"
        ]:
            return "u2r"

        # ---------- UNSW attack categories ----------
        if label in [
            "fuzzers", "analysis", "backdoor", "exploits",
            "generic", "reconnaissance", "shellcode", "worms"
        ]:
            return "probe"   # you can refine later

        # ---------- DEFAULT ----------
        return "probe"
    if mode == "multiclass":

        df['label'] = df['label'].apply(map_attack)
    else:
        df['label'] = df['label'].apply(
            lambda x: "attack" if x not in ["normal", "benign"] else "normal"
        )

    return df
