"""Ensemble ML model for network intrusion detection.

Combines Random Forest (classification), Isolation Forest (anomaly detection),
and a Deep Neural Network for robust detection with low false positive rates.
"""

import os
import time
from pathlib import Path
from typing import Optional, Tuple

import numpy as np
import joblib
from loguru import logger
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    f1_score,
)

from src.config import settings, MODELS_DIR


class IntrusionDetectionModel:
    """Ensemble model combining RF classifier + Isolation Forest + DNN.

    The model uses a voting mechanism:
    - Random Forest: Supervised classification (normal vs attack types)
    - Isolation Forest: Unsupervised anomaly detection (novel attacks)
    - DNN: Deep feature learning for complex patterns

    Final prediction uses weighted voting with configurable thresholds.
    """

    ATTACK_LABELS = {
        0: "Normal",
        1: "DoS",
        2: "Probe",
        3: "R2L",
        4: "U2R",
        5: "Unknown Attack",
    }

    def __init__(self):
        self.scaler: Optional[StandardScaler] = None
        self.rf_model: Optional[RandomForestClassifier] = None
        self.iso_forest: Optional[IsolationForest] = None
        self.dnn_model = None  # TensorFlow model (loaded on demand)
        self.is_trained = False
        self.model_version = "0.0.0"
        self._feature_importances: Optional[np.ndarray] = None

    def _build_dnn(self, input_dim: int, num_classes: int):
        """Build a deep neural network for intrusion classification."""
        try:
            import tensorflow as tf
            from tensorflow.keras import layers, models

            model = models.Sequential([
                layers.Input(shape=(input_dim,)),
                layers.Dense(128, activation='relu'),
                layers.BatchNormalization(),
                layers.Dropout(0.3),
                layers.Dense(64, activation='relu'),
                layers.BatchNormalization(),
                layers.Dropout(0.2),
                layers.Dense(32, activation='relu'),
                layers.Dropout(0.1),
                layers.Dense(num_classes, activation='softmax'),
            ])

            model.compile(
                optimizer=tf.keras.optimizers.Adam(learning_rate=0.001),
                loss='sparse_categorical_crossentropy',
                metrics=['accuracy'],
            )
            return model

        except ImportError:
            logger.warning("TensorFlow not available. DNN disabled.")
            return None

    def train(
        self,
        X: np.ndarray,
        y: np.ndarray,
        test_size: float = 0.2,
        use_dnn: bool = True,
    ) -> dict:
        """Train the ensemble model on labeled data.

        Args:
            X: Feature matrix of shape (n_samples, n_features)
            y: Label array of shape (n_samples,)
            test_size: Proportion of data for testing
            use_dnn: Whether to train the DNN component

        Returns:
            Dictionary with training metrics
        """
        logger.info(f"Training on {X.shape[0]} samples with {X.shape[1]} features")
        start_time = time.time()

        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )

        # Scale features
        self.scaler = StandardScaler()
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)

        # 1. Random Forest Classifier
        logger.info("Training Random Forest...")
        self.rf_model = RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            n_jobs=-1,
            random_state=42,
            class_weight='balanced',
        )
        self.rf_model.fit(X_train_scaled, y_train)
        rf_pred = self.rf_model.predict(X_test_scaled)
        rf_accuracy = accuracy_score(y_test, rf_pred)
        logger.info(f"RF Accuracy: {rf_accuracy:.4f}")

        # 2. Isolation Forest (trained on normal traffic only)
        logger.info("Training Isolation Forest...")
        normal_mask = y_train == 0
        X_normal = X_train_scaled[normal_mask]
        self.iso_forest = IsolationForest(
            n_estimators=100,
            contamination=0.1,
            random_state=42,
            n_jobs=-1,
        )
        self.iso_forest.fit(X_normal)

        # 3. DNN (optional)
        dnn_accuracy = 0.0
        if use_dnn:
            logger.info("Training Deep Neural Network...")
            num_classes = len(np.unique(y))
            self.dnn_model = self._build_dnn(X_train.shape[1], num_classes)
            if self.dnn_model is not None:
                self.dnn_model.fit(
                    X_train_scaled, y_train,
                    epochs=50,
                    batch_size=256,
                    validation_split=0.15,
                    verbose=0,
                )
                dnn_pred = np.argmax(
                    self.dnn_model.predict(X_test_scaled, verbose=0), axis=1
                )
                dnn_accuracy = accuracy_score(y_test, dnn_pred)
                logger.info(f"DNN Accuracy: {dnn_accuracy:.4f}")

        # Store feature importances
        self._feature_importances = self.rf_model.feature_importances_

        self.is_trained = True
        self.model_version = f"1.0.{int(time.time()) % 10000}"
        elapsed = time.time() - start_time

        # Evaluation metrics
        metrics = {
            "rf_accuracy": rf_accuracy,
            "rf_f1": f1_score(y_test, rf_pred, average='weighted'),
            "dnn_accuracy": dnn_accuracy,
            "training_time_seconds": round(elapsed, 2),
            "model_version": self.model_version,
            "n_samples": X.shape[0],
            "n_features": X.shape[1],
            "classification_report": classification_report(
                y_test, rf_pred, output_dict=True
            ),
        }

        logger.info(f"Training complete in {elapsed:.2f}s. Version: {self.model_version}")
        return metrics

    def predict(self, features: np.ndarray) -> Tuple[int, float, str]:
        """Predict whether traffic is normal or an attack.

        Uses ensemble voting between RF, Isolation Forest, and DNN.

        Args:
            features: Feature vector of shape (n_features,) or (1, n_features)

        Returns:
            Tuple of (label, confidence, attack_type_name)
        """
        if not self.is_trained:
            raise RuntimeError("Model not trained. Call train() or load() first.")

        if features.ndim == 1:
            features = features.reshape(1, -1)

        # Scale features
        features_scaled = self.scaler.transform(features)

        # RF prediction with probability
        rf_pred = self.rf_model.predict(features_scaled)[0]
        rf_proba = np.max(self.rf_model.predict_proba(features_scaled)[0])

        # Isolation Forest anomaly score (-1 = anomaly, 1 = normal)
        iso_score = self.iso_forest.decision_function(features_scaled)[0]
        iso_pred = 1 if iso_score < -0.1 else 0  # anomaly if score < threshold

        # DNN prediction (if available)
        dnn_pred = 0
        dnn_confidence = 0.5
        if self.dnn_model is not None:
            dnn_proba = self.dnn_model.predict(features_scaled, verbose=0)[0]
            dnn_pred = int(np.argmax(dnn_proba))
            dnn_confidence = float(np.max(dnn_proba))

        # Ensemble voting (weighted)
        votes = {
            "rf": (rf_pred, rf_proba, 0.45),
            "iso": (iso_pred, abs(iso_score), 0.25),
            "dnn": (dnn_pred, dnn_confidence, 0.30),
        }

        # Weighted confidence
        is_attack_score = 0.0
        for model_name, (pred, conf, weight) in votes.items():
            if pred != 0:  # Attack
                is_attack_score += weight * conf
            else:
                is_attack_score -= weight * conf

        # Final decision
        if is_attack_score > 0 and rf_proba > settings.confidence_threshold:
            final_label = rf_pred
            confidence = min(rf_proba, 0.99)
        elif is_attack_score > settings.anomaly_threshold:
            final_label = rf_pred if rf_pred != 0 else 5  # Unknown attack
            confidence = abs(is_attack_score)
        else:
            final_label = 0
            confidence = 1.0 - abs(is_attack_score)

        attack_name = self.ATTACK_LABELS.get(final_label, "Unknown")
        return int(final_label), float(np.clip(confidence, 0, 1)), attack_name

    def save(self, path: Path = None) -> str:
        """Save model artifacts to disk."""
        save_dir = path or MODELS_DIR
        save_dir.mkdir(parents=True, exist_ok=True)

        joblib.dump(self.scaler, save_dir / "scaler.pkl")
        joblib.dump(self.rf_model, save_dir / "rf_model.pkl")
        joblib.dump(self.iso_forest, save_dir / "iso_forest.pkl")

        if self.dnn_model is not None:
            self.dnn_model.save(save_dir / "dnn_model.keras")

        # Save metadata
        metadata = {
            "version": self.model_version,
            "is_trained": self.is_trained,
            "timestamp": time.time(),
        }
        joblib.dump(metadata, save_dir / "metadata.pkl")

        logger.info(f"Model saved to {save_dir}")
        return str(save_dir)

    def load(self, path: Path = None) -> bool:
        """Load model artifacts from disk."""
        load_dir = path or MODELS_DIR

        try:
            self.scaler = joblib.load(load_dir / "scaler.pkl")
            self.rf_model = joblib.load(load_dir / "rf_model.pkl")
            self.iso_forest = joblib.load(load_dir / "iso_forest.pkl")

            dnn_path = load_dir / "dnn_model.keras"
            if dnn_path.exists():
                try:
                    import tensorflow as tf
                    self.dnn_model = tf.keras.models.load_model(dnn_path)
                except ImportError:
                    logger.warning("TensorFlow not available for DNN loading.")

            metadata = joblib.load(load_dir / "metadata.pkl")
            self.model_version = metadata.get("version", "unknown")
            self.is_trained = True
            self._feature_importances = self.rf_model.feature_importances_

            logger.info(f"Model loaded (version: {self.model_version})")
            return True

        except FileNotFoundError:
            logger.warning(f"No model found at {load_dir}")
            return False
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            return False

    @property
    def feature_importances(self) -> Optional[np.ndarray]:
        """Return feature importance scores from the RF model."""
        return self._feature_importances
