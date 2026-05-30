"""Model training pipeline with data loading and preprocessing.

Supports training on NSL-KDD dataset and custom PCAP-derived datasets.
"""

import os
from pathlib import Path
from typing import Optional, Tuple

import numpy as np
import pandas as pd
from loguru import logger
from sklearn.preprocessing import LabelEncoder

from src.config import MODELS_DIR, DATA_DIR
from src.ml.model import IntrusionDetectionModel



# NSL-KDD attack category mapping
ATTACK_CATEGORY_MAP = {
    "normal": 0,
    # DoS attacks
    "back": 1, "land": 1, "neptune": 1, "pod": 1,
    "smurf": 1, "teardrop": 1, "apache2": 1, "udpstorm": 1,
    "processtable": 1, "worm": 1, "mailbomb": 1,
    # Probe attacks
    "satan": 2, "ipsweep": 2, "nmap": 2, "portsweep": 2,
    "mscan": 2, "saint": 2,
    # R2L attacks
    "guess_passwd": 3, "ftp_write": 3, "imap": 3, "phf": 3,
    "multihop": 3, "warezmaster": 3, "warezclient": 3,
    "spy": 3, "xlock": 3, "xsnoop": 3, "snmpguess": 3,
    "snmpgetattack": 3, "httptunnel": 3, "sendmail": 3,
    "named": 3,
    # U2R attacks
    "buffer_overflow": 4, "loadmodule": 4, "rootkit": 4,
    "perl": 4, "sqlattack": 4, "xterm": 4, "ps": 4,
}



class ModelTrainer:
    """Handles end-to-end model training pipeline.

    Supports:
    - Loading NSL-KDD dataset (standard IDS benchmark)
    - Generating synthetic training data for testing
    - Training and evaluating the ensemble model
    - Saving trained model artifacts
    """

    def __init__(self):
        self.model = IntrusionDetectionModel()
        self.label_encoder = LabelEncoder()

    def load_nsl_kdd(self, train_path: str, test_path: str = None) -> Tuple[np.ndarray, np.ndarray]:
        """Load and preprocess the NSL-KDD dataset."""
        col_names = [
            "duration", "protocol_type", "service", "flag", "src_bytes",
            "dst_bytes", "land", "wrong_fragment", "urgent", "hot",
            "num_failed_logins", "logged_in", "num_compromised",
            "root_shell", "su_attempted", "num_root",
            "num_file_creations", "num_shells", "num_access_files",
            "num_outbound_cmds", "is_host_login", "is_guest_login",
            "count", "srv_count", "serror_rate", "srv_serror_rate",
            "rerror_rate", "srv_rerror_rate", "same_srv_rate",
            "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
            "dst_host_srv_count", "dst_host_same_srv_rate",
            "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
            "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
            "dst_host_srv_serror_rate", "dst_host_rerror_rate",
            "dst_host_srv_rerror_rate", "label", "difficulty",
        ]

        logger.info(f"Loading NSL-KDD from {train_path}")
        df = pd.read_csv(train_path, names=col_names, header=None)


        # Map attack names to categories
        df["attack_cat"] = df["label"].str.strip().str.lower().map(
            lambda x: ATTACK_CATEGORY_MAP.get(x, 5)
        )

        # Encode categorical features
        categorical_cols = ["protocol_type", "service", "flag"]
        for col in categorical_cols:
            df[col] = self.label_encoder.fit_transform(df[col].astype(str))

        # Remove non-feature columns
        feature_cols = [c for c in df.columns if c not in ["label", "difficulty", "attack_cat"]]
        X = df[feature_cols].values.astype(np.float64)
        y = df["attack_cat"].values.astype(np.int32)

        logger.info(f"Loaded {len(df)} samples. Classes: {np.unique(y, return_counts=True)}")
        return X, y

    def generate_synthetic_data(self, n_samples: int = 10000) -> Tuple[np.ndarray, np.ndarray]:
        """Generate synthetic network traffic data for testing/demo.

        Creates realistic-looking feature distributions for normal
        traffic and various attack types.
        """
        logger.info(f"Generating {n_samples} synthetic samples")
        np.random.seed(42)
        n_features = 41


        # Normal traffic (60% of data)
        n_normal = int(n_samples * 0.6)
        normal = np.random.normal(loc=0.3, scale=0.15, size=(n_normal, n_features))
        normal = np.clip(normal, 0, 1)
        normal[:, 0] = np.random.exponential(2, n_normal)  # duration
        normal[:, 8] = np.random.poisson(5, n_normal)  # count
        y_normal = np.zeros(n_normal, dtype=np.int32)

        # DoS attack (15%)
        n_dos = int(n_samples * 0.15)
        dos = np.random.normal(loc=0.7, scale=0.2, size=(n_dos, n_features))
        dos[:, 0] = np.random.exponential(0.1, n_dos)  # short duration
        dos[:, 8] = np.random.poisson(300, n_dos)  # high count
        dos[:, 9] = np.random.poisson(250, n_dos)  # high srv_count
        dos[:, 37] = np.random.exponential(10000, n_dos)  # high bytes/sec
        y_dos = np.ones(n_dos, dtype=np.int32)

        # Probe attack (10%)
        n_probe = int(n_samples * 0.10)
        probe = np.random.normal(loc=0.5, scale=0.2, size=(n_probe, n_features))
        probe[:, 0] = np.random.exponential(5, n_probe)  # medium duration
        probe[:, 36] = np.random.poisson(50, n_probe)  # many unique ports
        probe[:, 10] = np.random.uniform(0.5, 1.0, n_probe)  # high serror_rate
        y_probe = np.full(n_probe, 2, dtype=np.int32)


        # R2L attack (10%)
        n_r2l = int(n_samples * 0.10)
        r2l = np.random.normal(loc=0.4, scale=0.15, size=(n_r2l, n_features))
        r2l[:, 0] = np.random.exponential(30, n_r2l)  # long duration
        r2l[:, 2] = np.random.exponential(500, n_r2l)  # many src bytes
        r2l[:, 30] = np.random.uniform(0.0, 0.3, n_r2l)  # low payload ratio
        y_r2l = np.full(n_r2l, 3, dtype=np.int32)

        # U2R attack (5%)
        n_u2r = n_samples - n_normal - n_dos - n_probe - n_r2l
        u2r = np.random.normal(loc=0.45, scale=0.2, size=(n_u2r, n_features))
        u2r[:, 0] = np.random.exponential(10, n_u2r)
        u2r[:, 7] = np.random.poisson(2, n_u2r)  # urgent flag
        y_u2r = np.full(n_u2r, 4, dtype=np.int32)

        # Combine all
        X = np.vstack([normal, dos, probe, r2l, u2r])
        y = np.concatenate([y_normal, y_dos, y_probe, y_r2l, y_u2r])

        # Shuffle
        indices = np.random.permutation(len(X))
        return X[indices], y[indices]

    def train_model(
        self,
        X: np.ndarray = None,
        y: np.ndarray = None,
        use_synthetic: bool = True,
        use_dnn: bool = False,
        save: bool = True,
    ) -> dict:
        """Full training pipeline.

        Args:
            X: Feature matrix (optional if use_synthetic=True)
            y: Labels (optional if use_synthetic=True)
            use_synthetic: Generate synthetic data if X/y not provided
            use_dnn: Include DNN in ensemble
            save: Save model after training
        """
        if X is None or y is None:
            if use_synthetic:
                X, y = self.generate_synthetic_data(n_samples=15000)
            else:
                raise ValueError("No training data. Provide X,y or set use_synthetic=True")

        metrics = self.model.train(X, y, use_dnn=use_dnn)

        if save:
            self.model.save()

        return metrics

    def get_model(self) -> IntrusionDetectionModel:
        """Return the trained model instance."""
        return self.model
