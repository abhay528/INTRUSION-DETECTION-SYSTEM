"""FastAPI application for the IDS dashboard and monitoring API.

Provides REST endpoints for:
- Real-time monitoring statistics
- Alert management
- Model status and retraining
- WebSocket for live updates
"""

import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, FileResponse
from loguru import logger

from src.config import settings
from src.ml.model import IntrusionDetectionModel
from src.ml.trainer import ModelTrainer
from src.detection.engine import DetectionEngine
from src.alerting.alert_manager import AlertManager


# Global state
alert_manager = AlertManager()
detection_engine: DetectionEngine = None
ws_connections: list[WebSocket] = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle management."""
    global detection_engine

    # Startup: Train or load model
    logger.info("Initializing AI-IDS system...")
    trainer = ModelTrainer()

    model = IntrusionDetectionModel()
    if not model.load():
        logger.info("No saved model found. Training with synthetic data...")
        metrics = trainer.train_model(use_synthetic=True, use_dnn=False)
        model = trainer.get_model()
        logger.info(f"Model trained: accuracy={metrics['rf_accuracy']:.4f}")

    detection_engine = DetectionEngine(model=model)
    detection_engine.register_alert_callback(
        lambda result: alert_manager.create_alert(result)
    )

    logger.info("AI-IDS system ready.")
    yield

    # Shutdown
    if detection_engine:
        detection_engine.stop()
    logger.info("AI-IDS system shut down.")


app = FastAPI(
    title="AI-Powered Intrusion Detection System",
    description="Real-time network intrusion detection using ML",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount dashboard static files (CSS, JS, etc.)
_dashboard_dir = Path(__file__).parent.parent.parent / "dashboard"
if _dashboard_dir.exists():
    app.mount(
        "/dashboard",
        StaticFiles(directory=str(_dashboard_dir), html=True),
        name="dashboard",
    )


# --- REST Endpoints ---

@app.get("/", response_class=HTMLResponse)
async def dashboard():
    """Serve the monitoring dashboard."""
    dashboard_path = _dashboard_dir / "index.html"
    if dashboard_path.exists():
        return FileResponse(dashboard_path)
    return HTMLResponse("<h1>AI-IDS Dashboard</h1><p>Dashboard files not found.</p>")


@app.get("/api/health")
async def health_check():
    """System health check endpoint."""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "model_loaded": detection_engine is not None and detection_engine.model is not None,
        "model_version": detection_engine.model.model_version if detection_engine and detection_engine.model else None,
    }


@app.get("/api/stats")
async def get_stats():
    """Get system-wide statistics."""
    engine_stats = detection_engine.stats if detection_engine else {}
    return {
        "detection": engine_stats,
        "alerts": alert_manager.stats,
        "system": {
            "uptime": datetime.now().isoformat(),
            "ws_connections": len(ws_connections),
        },
    }


@app.get("/api/alerts")
async def get_alerts(limit: int = 50, severity: str = None):
    """Get recent alerts with optional severity filter."""
    alerts = alert_manager.get_alerts(limit=limit, severity=severity)
    return {"alerts": [a.to_dict() for a in alerts], "total": len(alerts)}



@app.post("/api/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: str):
    """Acknowledge a specific alert."""
    success = alert_manager.acknowledge_alert(alert_id)
    if not success:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"status": "acknowledged", "alert_id": alert_id}


@app.get("/api/threats")
async def get_threats(limit: int = 20):
    """Get recent detected threats."""
    if detection_engine is None:
        return {"threats": []}
    threats = detection_engine.get_threats(n=limit)
    return {
        "threats": [
            {
                "timestamp": t.timestamp.isoformat(),
                "src_ip": t.src_ip,
                "dst_ip": t.dst_ip,
                "src_port": t.src_port,
                "dst_port": t.dst_port,
                "protocol": t.protocol,
                "attack_type": t.attack_type,
                "confidence": round(t.confidence, 4),
                "severity": t.severity,
            }
            for t in threats
        ]
    }


@app.post("/api/model/retrain")
async def retrain_model():
    """Trigger model retraining with synthetic data."""
    global detection_engine
    try:
        trainer = ModelTrainer()
        metrics = trainer.train_model(use_synthetic=True, use_dnn=False)
        detection_engine.set_model(trainer.get_model())
        return {"status": "success", "metrics": metrics}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/model/info")
async def model_info():
    """Get model information and feature importances."""
    if detection_engine is None or detection_engine.model is None:
        raise HTTPException(status_code=503, detail="Model not loaded")

    model = detection_engine.model
    importances = model.feature_importances
    return {
        "version": model.model_version,
        "is_trained": model.is_trained,
        "attack_labels": model.ATTACK_LABELS,
        "top_features": (
            sorted(
                enumerate(importances),
                key=lambda x: x[1],
                reverse=True,
            )[:10]
            if importances is not None
            else []
        ),
    }



# --- WebSocket for Real-time Updates ---

@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    """WebSocket endpoint for real-time alert streaming."""
    await websocket.accept()
    ws_connections.append(websocket)
    logger.info(f"WebSocket client connected. Total: {len(ws_connections)}")

    # Register for alert notifications
    async def send_alert(alert_dict):
        try:
            await websocket.send_json({"type": "alert", "data": alert_dict})
        except Exception:
            pass

    alert_manager.subscribe_ws(send_alert)

    try:
        while True:
            # Send periodic stats updates
            await asyncio.sleep(settings.ws_heartbeat_interval)
            stats = {
                "type": "stats",
                "data": {
                    "detection": detection_engine.stats if detection_engine else {},
                    "alerts": alert_manager.stats,
                },
            }
            await websocket.send_json(stats)
    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug(f"WebSocket error: {e}")
    finally:
        ws_connections.remove(websocket)
        alert_manager.unsubscribe_ws(send_alert)
        logger.info(f"WebSocket client disconnected. Total: {len(ws_connections)}")


@app.websocket("/ws/traffic")
async def websocket_traffic(websocket: WebSocket):
    """WebSocket endpoint for real-time traffic monitoring."""
    await websocket.accept()

    try:
        while True:
            await asyncio.sleep(1)
            if detection_engine:
                recent = detection_engine.get_recent_results(n=10)
                data = [
                    {
                        "timestamp": r.timestamp.isoformat(),
                        "src_ip": r.src_ip,
                        "dst_ip": r.dst_ip,
                        "protocol": r.protocol,
                        "is_threat": r.is_threat,
                        "attack_type": r.attack_type,
                    }
                    for r in recent
                ]
                await websocket.send_json({"type": "traffic", "data": data})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
