import pandas as pd
import os

# Correct absolute/relative path
folder_path = "raw/cicids"

all_files = [f for f in os.listdir(folder_path) if f.endswith(".csv")]

df_list = []

for file in all_files:
    path = os.path.join(folder_path, file)
    print(f"Loading {file}")
    
    df = pd.read_csv(path)
    
    # Remove unwanted spaces in column names
    df.columns = df.columns.str.strip()
    
    # Ensure label column exists
    if 'Label' in df.columns:
        df['Label'] = df['Label'].str.strip().str.lower()
    else:
        print(f"⚠️ Skipping {file} (no Label column)")
        continue
    
    df_list.append(df)

# Merge all files
final_df = pd.concat(df_list, ignore_index=True)

# Create output folder automatically
output_path = "processed/dataset.csv"
os.makedirs(os.path.dirname(output_path), exist_ok=True)

# Save merged dataset
final_df.to_csv(output_path, index=False)

print("✅ Merged dataset saved!")

# Debug: check label distribution
print("\nLabel distribution:")
print(final_df['Label'].value_counts())