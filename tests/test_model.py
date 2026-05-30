"""Tests for the ML model and training pipeline."""

import numpy as np
import pytest
from src.ml.model import IntrusionDetectionModel
from src.ml.trainer import ModelTrainer


class TestModelTrainer:
    """Test the model training pipeline."""

    def test_synthetic_data_generation(self):
        trainer = ModelTrainer()
        X, y = trainer.generate_synthetic_data(n_samples=1000)
        assert X.shape == (1000, 41)
        assert y.shape == (1000,)
        assert set(np.unique(y)).issubset({0, 1, 2, 3, 4})

    def test_model_training(self):
        trainer = ModelTrainer()
        metrics = trainer.train_model(
            use_synthetic=True, use_dnn=False, save=False
        )
        assert metrics["rf_accuracy"] > 0.7
        assert metrics["rf_f1"] > 0.6
        assert "classification_report" in metrics

    def test_model_prediction(self):
        trainer = ModelTrainer()
        trainer.train_model(use_synthetic=True, use_dnn=False, save=False)
        model = trainer.get_model()

        # Normal traffic features
        normal_features = np.random.normal(0.3, 0.1, size=(41,))
        normal_features = np.clip(normal_features, 0, 1)
        label, confidence, name = model.predict(normal_features)
        assert label in range(6)
        assert 0 <= confidence <= 1
        assert isinstance(name, str)
