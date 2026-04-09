import pandas as pd
import numpy as np
import time
import os

# --- BULLETPROOF PATHING ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RECENT_DIR = os.path.join(BASE_DIR, "data", "recent")

def generate_hybrid_data():
    """Generates a randomized CSV with injected anomalies."""
    num_rows = 5000
    start_time = pd.Timestamp.now() - pd.Timedelta(days=np.random.randint(1, 30))
    
    # Base Data Generation
    df_user = pd.DataFrame({
        'Source': 'User_Endpoint',
        'Entity': [f'user_{np.random.randint(100, 200)}' for _ in range(num_rows)],
        'Activity': np.random.choice(['File_Read', 'Email_Send', 'HTTP_Access'], num_rows),
        'Metric': np.random.normal(50, 10, num_rows),
        'Timestamp': pd.date_range(start=start_time, periods=num_rows, freq='20s'),
        'Label': 'Normal'
    })

    df_net = pd.DataFrame({
        'Source': 'Network_IDS',
        'Entity': [f'10.0.0.{np.random.randint(2, 254)}' for _ in range(num_rows)],
        'Activity': 'Flow_Benign',
        'Metric': np.random.exponential(0.5, num_rows),
        'Timestamp': pd.date_range(start=start_time, periods=num_rows, freq='10s'),
        'Label': 'Benign'
    })

    hybrid = pd.concat([df_user, df_net], ignore_index=True)

    # Random Injection
    indices = np.random.choice(hybrid.index, size=50, replace=False)
    hybrid.loc[indices, ['Activity', 'Metric', 'Label']] = ['Anomaly_Detected', 9999, 'Threat']

    # Force save to the absolute path
    os.makedirs(RECENT_DIR, exist_ok=True)
    filename = os.path.join(RECENT_DIR, f"logs_{int(time.time())}.csv")
    hybrid.sample(frac=1).to_csv(filename, index=False)
    
    return filename

if __name__ == "__main__":
    generate_hybrid_data()