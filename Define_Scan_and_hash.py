import pandas as pd
import hashlib
from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern

# ---------------------------
# 1️⃣ Load dataset
# ---------------------------
df = pd.read_parquet(r"D:\TM\OTHERS\malaysia_fake_dataset.parquet")

# ---------------------------
# 2️⃣ Initialize Presidio
# ---------------------------
analyzer = AnalyzerEngine()

# ---------------------------
# 3️⃣ Add custom recognizer for Malaysian IC
# ---------------------------
ic_pattern = Pattern("Malaysian IC", r"\b\d{6}-\d{2}-\d{4}\b", 0.9)
ic_recognizer = PatternRecognizer(
    supported_entity="IC_NUMBER_MY",
    patterns=[ic_pattern]
)
analyzer.registry.add_recognizer(ic_recognizer)

# ---------------------------
# 4️⃣ Hashing function
# ---------------------------

def hash_value(value: str) -> str:
    """SHA256 hashing"""
    return hashlib.sha256(value.encode()).hexdigest()

def mask_value(value: str) -> str:
    """Default masking (keep first/last char, mask the rest)"""
    if len(value) <= 2:
        return "*" * len(value)
    return value[0] + "*" * (len(value) - 2) + value[-1]

# ---------------------------
# 5️⃣ Save scan log as CSV
# ---------------------------
def save_scan_log(df, pii_columns, output_file=r"D:\TM\OTHERS\scan_log.csv"):
    log_records = []
    for idx, row in df.iterrows():
        for col in pii_columns:
            text = str(row[col])
            results = analyzer.analyze(text=text, entities=["PERSON","IC_NUMBER_MY"], language="en")
            for r in results:
                log_records.append({
                    "Row": idx,
                    "Column": col,
                    "Value": text,
                    "Entity": r.entity_type,
                    "Start": r.start,
                    "End": r.end,
                    "Score": round(r.score, 3)
                })
    log_df = pd.DataFrame(log_records)
    log_df.to_csv(output_file, index=False, encoding="utf-8-sig")
    print(f"✅ Scan log saved to {output_file}")
    return log_df

# ---------------------------
# 6️⃣ Two-loop process
# ---------------------------
pii_columns = []

# Loop 1: Detect which columns have PII
for col in df.columns:
    sample_data = df[col].dropna().astype(str).head(20)
    for val in sample_data:
        results = analyzer.analyze(text=val, entities=[], language="en")
        if results:
            pii_columns.append(col)
            break

print("PII Columns detected:", pii_columns)

# Save detection log
scan_log = save_scan_log(df, pii_columns, output_file=r"D:\TM\OTHERS\scan_log.csv")

# Loop 2: Anonymize PII values
for col in pii_columns:
    def anonymize_text(text, method="mask"):  # <-- default is masking
        if pd.isna(text):
            return text
        text = str(text)
        results = analyzer.analyze(text=text, entities=[], language="en")
        if not results:
            return text
        for res in results:
            entity_text = text[res.start:res.end]
            if method == "hash":
                replacement = hash_value(entity_text)
            else:
                replacement = mask_value(entity_text)  # <-- default masking
            text = text.replace(entity_text, replacement)
        return text

    df[col] = df[col].apply(lambda x: anonymize_text(x, method="mask"))

# ---------------------------
# 7️⃣ Save final dataset
# ---------------------------
df.to_parquet(r"D:\TM\OTHERS\output_hashed.parquet", index=False)
print("✅ PII hashed dataset saved as 'output_hashed.parquet'")
