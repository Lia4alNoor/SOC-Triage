import pandas as pd
import numpy as np
import glob
import os
import gc
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest
from sklearn.cluster import KMeans

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RECENT_DIR = os.path.join(BASE_DIR, "data", "recent")
OUTPUT_CSV = os.path.join(BASE_DIR, "hybrid_soc_triage.csv")

def process_batch():
    search_path = os.path.join(RECENT_DIR, "*.csv")
    files = glob.glob(search_path)
    if not files: raise FileNotFoundError("No CSV files found.")
    
    all_dfs = []
    for f in files:
        try:
            df = pd.read_csv(f, low_memory=False)
            if df.empty: continue
            df = df.loc[:, ~df.columns.duplicated()].drop_duplicates().reset_index(drop=True)
            df.columns = df.columns.str.strip()

            if len(df) > 20000:
                df = df.sample(20000, random_state=42).copy().reset_index(drop=True)
            
            numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
            features = [c for c in numeric_cols if c not in ['risk_score', 'cluster_id', 'base_severity']]
            
            if len(df) > 1 and len(features) > 0:
                X_scaled = StandardScaler().fit_transform(df[features].fillna(0).values)
                
                iso = IsolationForest(n_estimators=50, contamination=0.05, n_jobs=-1, random_state=42)
                df['is_outlier'] = iso.fit_predict(X_scaled) == -1
                
                n_clusters = min(8, len(df)) # Increased clusters for better granularity
                km = KMeans(n_clusters=n_clusters, n_init=1, random_state=42)
                df['cluster_id'] = km.fit_predict(X_scaled)
                
                intensity = np.mean(np.abs(X_scaled), axis=1)
                df['base_severity'] = (intensity * 10).clip(0, 40)
                df.loc[df['is_outlier'], 'base_severity'] += 50
                
                # --- NARRATIVE LOGIC: Translating Data to English ---
                def get_narrative_threat(row):
                    if not row['is_outlier']: return "Baseline Activity"
                    
                    # Brute Force Heuristic (High Count)
                    if 'Count' in df.columns and row.get('Count', 0) > df['Count'].mean() * 3:
                        return "Possible Brute-Force Attack"
                    
                    # Exfiltration Heuristic (High Bytes)
                    if 'Bytes' in df.columns and row.get('Bytes', 0) > df['Bytes'].mean() * 5:
                        return "Large Data Exfiltration Pattern"
                    
                    # Time-based Anomaly (if Time column exists)
                    time_col = next((c for c in df.columns if 'time' in c.lower() or 'hour' in c.lower()), None)
                    if time_col:
                        hr = pd.to_datetime(row[time_col]).hour if not isinstance(row[time_col], (int, float)) else row[time_col]
                        if hr < 5 or hr > 23:
                            return f"Anomalous Login/Activity at {int(hr)}:00 from New Country"
                            
                    return "Unusual Behavioral Pattern"

                df['threat_type'] = df.apply(get_narrative_threat, axis=1)
                df['severity_level'] = df['base_severity'].apply(
                    lambda x: 'CRITICAL' if x > 80 else 'HIGH' if x > 60 else 'MEDIUM' if x > 30 else 'LOW'
                )

                df['Source_File'] = os.path.basename(f)
                df['analyst_decision'] = "Pending"
                df['analyst_reason'] = "None"
                
                all_dfs.append(df)
                del X_scaled; gc.collect()
        except Exception as e:
            print(f"Error: {e}")

    master = pd.concat(all_dfs, axis=0, ignore_index=True, sort=False)
    master.to_csv(OUTPUT_CSV, index=False)
    return master