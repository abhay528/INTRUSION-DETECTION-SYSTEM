# AI-Powered Network Intrusion Detection System

A production-grade, real-time network intrusion detection system powered by machine learning. Combines packet capture, statistical feature engineering, ensemble ML models, and a modern real-time dashboard for monitoring and alerting.

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3+-orange)
![License](https://img.shields.io/badge/License-MIT-purple)

## Architecture

```
                    +-----------------+
                    |  Network Traffic |
                    +--------+--------+
                             |
                    +--------v--------+
                    |  Packet Capture  |  (Scapy)
                    +--------+--------+
                             |
                    +--------v--------+
                    | Feature Extract  |  (41 statistical features)
                    +--------+--------+
                             |
              +--------------+--------------+
              |              |              |
     +--------v---+  +------v------+  +----v-------+
     | Random     |  | Isolation   |  | Deep Neural|
     | Forest     |  | Forest      |  | Network    |
     +--------+---+  +------+------+  +----+-------+
              |              |              |
              +--------------+--------------+
                             |
                    +--------v--------+
                    | Ensemble Voting  |
                    +--------+--------+
                             |
              +--------------+--------------+
              |                             |
     +--------v--------+          +--------v--------+
     | Alert Manager    |          | REST API        |
     | (Rate Limited)   |          | (FastAPI)       |
     +--------+--------+          +--------+--------+
              |                             |
     +--------v--------+          +--------v--------+
     | Email/Log/WS     |          | Web Dashboard   |
     +-----------------+          +-----------------+
```

## Features

- **Real-time Packet Capture** - Live network monitoring using Scapy
- **ML Ensemble Detection** - Random Forest + Isolation Forest + DNN
- **41 Statistical Features** - NSL-KDD compatible feature engineering
- **5 Attack Categories** - DoS, Probe, R2L, U2R, Unknown
- **Real-time Dashboard** - Modern WebSocket-powered UI
- **Alert Management** - Rate limiting, deduplication, multi-channel
- **REST API** - Full monitoring and control API
- **Docker Support** - One-command deployment
- **CLI Interface** - Train, detect, demo modes


## Quick Start

### Prerequisites

- Python 3.11+
- pip or conda
- Root/sudo access (for packet capture)

### Installation

```bash
# Clone the repository
git clone https://github.com/abhay528/INTRUSION-DETECTION-SYSTEM.git
cd INTRUSION-DETECTION-SYSTEM

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# Install dependencies
pip install -r requirements.txt

# Copy environment file
cp .env.example .env
```

### Train the Model

```bash
# Train with synthetic data (for demo/testing)
python main.py train

# Train with NSL-KDD dataset (download separately)
# python main.py train --dataset path/to/KDDTrain+.txt
```

### Run the System

```bash
# Start the web server + dashboard
python main.py serve

# Start live detection (requires root)
sudo python main.py detect --interface eth0

# Run a demo with simulated traffic
python main.py demo
```

### Access the Dashboard

Open `http://localhost:8000` in your browser.

## Docker Deployment

```bash
# Build and run
docker-compose up -d

# View logs
docker-compose logs -f ids
```


## Project Structure

```
INTRUSION-DETECTION-SYSTEM/
├── main.py                     # CLI entry point
├── requirements.txt            # Python dependencies
├── Dockerfile                  # Container build
├── docker-compose.yml          # Container orchestration
├── .env.example                # Environment template
├── pytest.ini                  # Test configuration
├── src/
│   ├── config.py               # Settings management
│   ├── capture/
│   │   ├── packet_capture.py   # Raw packet capture (Scapy)
│   │   └── feature_extractor.py # Statistical feature engineering
│   ├── ml/
│   │   ├── model.py            # Ensemble ML model
│   │   └── trainer.py          # Training pipeline
│   ├── detection/
│   │   └── engine.py           # Real-time detection orchestrator
│   ├── alerting/
│   │   └── alert_manager.py    # Alert handling & rate limiting
│   ├── api/
│   │   └── main.py             # FastAPI REST API + WebSocket
│   └── utils/
│       └── logger.py           # Logging configuration
├── dashboard/
│   ├── index.html              # Dashboard UI
│   ├── style.css               # Styles (dark theme)
│   └── app.js                  # Real-time dashboard logic
├── tests/
│   ├── test_model.py           # ML model tests
│   ├── test_feature_extractor.py # Feature extraction tests
│   ├── test_alert_manager.py   # Alert system tests
│   └── test_api.py             # API endpoint tests
├── data/                       # Training data (gitignored)
├── models/                     # Saved models (gitignored)
└── logs/                       # Application logs (gitignored)
```

## API Reference

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/health` | GET | System health check |
| `/api/stats` | GET | Detection & alert statistics |
| `/api/alerts` | GET | Recent alerts (filterable) |
| `/api/alerts/{id}/acknowledge` | POST | Acknowledge an alert |
| `/api/threats` | GET | Recent detected threats |
| `/api/model/info` | GET | Model version & metrics |
| `/api/model/retrain` | POST | Trigger model retraining |
| `/ws/alerts` | WS | Real-time alert stream |
| `/ws/traffic` | WS | Real-time traffic feed |


## ML Model Details

### Ensemble Architecture

| Component | Type | Purpose |
|-----------|------|---------|
| Random Forest | Supervised | Multi-class attack classification |
| Isolation Forest | Unsupervised | Novel/zero-day attack detection |
| Deep Neural Network | Deep Learning | Complex pattern recognition |

### Attack Categories

| ID | Category | Examples |
|----|----------|----------|
| 0 | Normal | Legitimate traffic |
| 1 | DoS | SYN flood, Smurf, Neptune |
| 2 | Probe | Port scan, IP sweep, Nmap |
| 3 | R2L | Remote-to-Local exploits |
| 4 | U2R | User-to-Root privilege escalation |
| 5 | Unknown | Novel attack patterns |

### Feature Engineering (41 Features)

Features extracted per-packet include:
- **Flow statistics**: duration, byte counts, packet ratios
- **Connection features**: count, srv_count, error rates
- **Host-based features**: dst_host patterns, same-service rates
- **Packet-level**: sizes, inter-arrival times, flag distributions
- **Derived**: bytes/sec, packets/sec, unique ports

## Testing

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=src --cov-report=html

# Run specific test file
pytest tests/test_model.py -v
```

## Configuration

All settings are managed via environment variables (`.env` file):

| Variable | Default | Description |
|----------|---------|-------------|
| `CAPTURE_INTERFACE` | eth0 | Network interface for capture |
| `ANOMALY_THRESHOLD` | 0.7 | Anomaly detection sensitivity |
| `CONFIDENCE_THRESHOLD` | 0.85 | Min confidence for classification |
| `ALERT_COOLDOWN_SECONDS` | 60 | Alert deduplication window |
| `MAX_ALERTS_PER_MINUTE` | 30 | Rate limit per source IP |

## Security Considerations

- Runs with minimal privileges (only NET_RAW/NET_ADMIN for capture)
- Input validation on all API endpoints
- Rate limiting on alert generation
- No sensitive data stored in plain text
- CORS configured (restrict in production)
- WebSocket connection limits enforced

## Performance Optimization

- Bounded packet buffer (deque) prevents memory exhaustion
- Stale flow cleanup prevents memory leaks
- Feature extraction uses NumPy vectorized operations
- Model inference < 5ms per packet on modern hardware
- WebSocket for push-based updates (no polling overhead)
- Async I/O throughout the API layer

## Future Improvements

- [ ] Integration with Suricata/Snort rule sets
- [ ] PCAP file replay for forensic analysis
- [ ] Automated model retraining on labeled feedback
- [ ] Multi-node distributed capture
- [ ] SIEM integration (Splunk, ELK)
- [ ] GeoIP visualization on map
- [ ] User authentication for dashboard
- [ ] SSL/TLS inspection support
- [ ] Custom rule engine for known signatures
- [ ] Prometheus metrics export

## License

MIT License - See [LICENSE](LICENSE) for details.
