"""Main entry point for the AI-Powered Intrusion Detection System.

Usage:
    python main.py serve        # Start the API server + dashboard
    python main.py train        # Train the ML model
    python main.py detect       # Start live detection (CLI mode)
    python main.py demo         # Run a demonstration with synthetic data
"""

import sys
import click
from loguru import logger


@click.group()
def cli():
    """AI-Powered Network Intrusion Detection System."""
    pass


@cli.command()
@click.option("--host", default="0.0.0.0", help="API host")
@click.option("--port", default=8000, type=int, help="API port")
def serve(host, port):
    """Start the API server and monitoring dashboard."""
    import uvicorn
    logger.info(f"Starting AI-IDS server on {host}:{port}")
    uvicorn.run(
        "src.api.main:app",
        host=host,
        port=port,
        reload=False,
        log_level="info",
    )



@cli.command()
@click.option("--samples", default=15000, type=int, help="Number of training samples")
@click.option("--dnn/--no-dnn", default=False, help="Include DNN training")
def train(samples, dnn):
    """Train the intrusion detection model."""
    from src.ml.trainer import ModelTrainer
    from rich.console import Console
    from rich.table import Table

    console = Console()
    console.print("\n[bold cyan]Training AI-IDS Model[/bold cyan]\n")

    trainer = ModelTrainer()
    metrics = trainer.train_model(
        use_synthetic=True,
        use_dnn=dnn,
    )

    # Display results
    table = Table(title="Training Results")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("RF Accuracy", f"{metrics['rf_accuracy']:.4f}")
    table.add_row("RF F1 Score", f"{metrics['rf_f1']:.4f}")
    table.add_row("DNN Accuracy", f"{metrics['dnn_accuracy']:.4f}")
    table.add_row("Training Time", f"{metrics['training_time_seconds']:.2f}s")
    table.add_row("Model Version", metrics['model_version'])
    table.add_row("Samples", str(metrics['n_samples']))
    console.print(table)
    console.print("\n[green]Model saved successfully![/green]\n")


@cli.command()
@click.option("--interface", default=None, help="Network interface to capture")
@click.option("--timeout", default=60, type=int, help="Capture timeout in seconds")
def detect(interface, timeout):
    """Start live network intrusion detection."""
    from src.ml.model import IntrusionDetectionModel
    from src.detection.engine import DetectionEngine
    from rich.console import Console

    console = Console()
    console.print("\n[bold cyan]Starting Live Detection[/bold cyan]\n")

    model = IntrusionDetectionModel()
    if not model.load():
        console.print("[yellow]No trained model. Training now...[/yellow]")
        from src.ml.trainer import ModelTrainer
        trainer = ModelTrainer()
        trainer.train_model(use_synthetic=True, use_dnn=False)
        model = trainer.get_model()

    engine = DetectionEngine(model=model)

    def on_threat(result):
        console.print(
            f"[bold red]THREAT[/bold red] [{result.severity.upper()}] "
            f"{result.attack_type} | "
            f"{result.src_ip}:{result.src_port} → "
            f"{result.dst_ip}:{result.dst_port} | "
            f"Confidence: {result.confidence:.1%}"
        )

    engine.register_alert_callback(on_threat)

    try:
        if interface:
            engine.capture.interface = interface
        engine.start_live_detection(timeout=timeout)
    except PermissionError:
        console.print("[red]Error: Root/sudo required for packet capture.[/red]")
    except KeyboardInterrupt:
        engine.stop()
        console.print(f"\n[cyan]Stats: {engine.stats}[/cyan]")



@cli.command()
def demo():
    """Run a demonstration with simulated network traffic."""
    import time
    import numpy as np
    from datetime import datetime
    from rich.console import Console
    from rich.live import Live
    from rich.table import Table
    from rich.panel import Panel

    from src.ml.trainer import ModelTrainer
    from src.ml.model import IntrusionDetectionModel
    from src.capture.packet_capture import PacketInfo
    from src.capture.feature_extractor import FeatureExtractor
    from src.detection.engine import DetectionEngine
    from src.alerting.alert_manager import AlertManager

    console = Console()
    console.print("\n[bold cyan]AI-IDS Demo Mode[/bold cyan]")
    console.print("Simulating network traffic analysis...\n")

    # Train model
    trainer = ModelTrainer()
    metrics = trainer.train_model(use_synthetic=True, use_dnn=False)
    model = trainer.get_model()
    console.print(f"[green]Model trained (accuracy: {metrics['rf_accuracy']:.2%})[/green]\n")

    # Create detection engine
    engine = DetectionEngine(model=model)
    alert_manager = AlertManager()
    engine.register_alert_callback(lambda r: alert_manager.create_alert(r))

    # Simulate packets
    np.random.seed(int(time.time()) % 1000)
    simulated_ips = [
        "192.168.1.100", "192.168.1.101", "10.0.0.50",
        "172.16.0.1", "8.8.8.8", "1.1.1.1",
        "203.0.113.42",  # Suspicious
        "198.51.100.99",  # Attacker
    ]

    results = []
    for i in range(100):
        pkt = PacketInfo(
            timestamp=time.time(),
            src_ip=np.random.choice(simulated_ips),
            dst_ip=np.random.choice(simulated_ips[:6]),
            src_port=np.random.randint(1024, 65535),
            dst_port=np.random.choice([80, 443, 22, 3306, 8080, 53]),
            protocol=np.random.choice(["TCP", "UDP", "ICMP"]),
            length=np.random.randint(40, 1500),
            flags=np.random.choice(["S", "SA", "A", "PA", "FA", "R", ""]),
            ttl=np.random.randint(32, 128),
            payload_size=np.random.randint(0, 1000),
        )
        result = engine.analyze_packet(pkt)
        if result:
            results.append(result)
        time.sleep(0.05)

    # Display results
    table = Table(title="Detection Results Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("Total Packets", str(len(results)))
    table.add_row("Threats Detected", str(sum(1 for r in results if r.is_threat)))
    table.add_row("Normal Traffic", str(sum(1 for r in results if not r.is_threat)))
    table.add_row("Alerts Generated", str(alert_manager.stats['total_alerts']))
    console.print(table)

    # Show sample threats
    threats = [r for r in results if r.is_threat][:5]
    if threats:
        console.print("\n[bold red]Sample Threats Detected:[/bold red]")
        for t in threats:
            console.print(
                f"  [{t.severity.upper()}] {t.attack_type} | "
                f"{t.src_ip} → {t.dst_ip}:{t.dst_port} | "
                f"Confidence: {t.confidence:.1%}"
            )

    console.print("\n[green]Demo complete![/green]\n")


if __name__ == "__main__":
    cli()
