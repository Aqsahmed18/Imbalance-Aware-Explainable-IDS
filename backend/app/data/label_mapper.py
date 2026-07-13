# Modified to preserve exact attack names across the multi-class taxonomy rather than rolling up to generic buckets
def normalize_label(label):
    label = str(label).lower().strip()
    
    # Unify normal/benign traffic
    if label in ["normal", "benign", "0", ""]:
        return "benign"
        
    # Return the explicit attack category natively
    return label