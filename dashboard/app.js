/**
 * AI-IDS Dashboard Application
 * Real-time monitoring interface for the Intrusion Detection System
 */

/**
 * Escape HTML special characters to prevent XSS when inserting into innerHTML.
 * @param {*} unsafe - Value to escape (coerced to string).
 * @returns {string} Escaped string safe for HTML interpolation.
 */
function escapeHtml(unsafe) {
    const str = String(unsafe ?? '');
    return str
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
}

class IDSDashboard {
    constructor() {
        this.wsAlerts = null;
        this.wsTraffic = null;
        this.alerts = [];
        this.trafficData = [];
        this.chartData = { labels: [], normal: [], threats: [] };
        this.maxChartPoints = 60;
        this.attackCounts = { DoS: 0, Probe: 0, R2L: 0, U2R: 0, Unknown: 0 };

        this.init();
    }

    init() {
        this.connectWebSockets();
        this.startPolling();
        this.setupEventListeners();
        this.initChart();
    }

    // --- WebSocket Connections ---
    connectWebSockets() {
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const host = window.location.host || 'localhost:8000';

        // Alerts WebSocket
        try {
            this.wsAlerts = new WebSocket(`${protocol}//${host}/ws/alerts`);
            this.wsAlerts.onmessage = (event) => this.handleAlertMessage(JSON.parse(event.data));
            this.wsAlerts.onclose = () => setTimeout(() => this.connectWebSockets(), 5000);
            this.wsAlerts.onerror = () => {};
        } catch (e) { /* Fallback to polling */ }

        // Traffic WebSocket
        try {
            this.wsTraffic = new WebSocket(`${protocol}//${host}/ws/traffic`);
            this.wsTraffic.onmessage = (event) => this.handleTrafficMessage(JSON.parse(event.data));
            this.wsTraffic.onerror = () => {};
        } catch (e) { /* Fallback to polling */ }
    }


    handleAlertMessage(msg) {
        if (msg.type === 'alert') {
            this.addAlert(msg.data);
        } else if (msg.type === 'stats') {
            this.updateStats(msg.data);
        }
    }

    handleTrafficMessage(msg) {
        if (msg.type === 'traffic') {
            this.updateTrafficTable(msg.data);
            this.updateChartData(msg.data);
        }
    }

    // --- REST API Polling (Fallback) ---
    startPolling() {
        this.fetchStats();
        this.fetchAlerts();
        setInterval(() => this.fetchStats(), 5000);
        setInterval(() => this.fetchAlerts(), 10000);
    }

    async fetchStats() {
        try {
            const resp = await fetch('/api/stats');
            if (resp.ok) {
                const data = await resp.json();
                this.updateStats(data);
            }
        } catch (e) { /* API not available */ }

        try {
            const resp = await fetch('/api/model/info');
            if (resp.ok) {
                const data = await resp.json();
                document.getElementById('modelVersion').textContent = `Model v${data.version}`;
            }
        } catch (e) {}
    }

    async fetchAlerts() {
        try {
            const resp = await fetch('/api/alerts?limit=30');
            if (resp.ok) {
                const data = await resp.json();
                data.alerts.forEach(alert => this.addAlert(alert, false));
            }
        } catch (e) { /* API not available */ }
    }


    // --- UI Updates ---
    updateStats(data) {
        const detection = data.detection || {};
        const alerts = data.alerts || {};

        this.animateValue('packetsAnalyzed', detection.packets_analyzed || 0);
        this.animateValue('threatsDetected', detection.threats_detected || 0);
        this.animateValue('activeAlerts', alerts.active_alerts || 0);
        this.animateValue('activeFlows', detection.active_flows || 0);
    }

    animateValue(elementId, newValue) {
        const el = document.getElementById(elementId);
        if (!el) return;
        const current = parseInt(el.textContent) || 0;
        if (current === newValue) return;

        const diff = newValue - current;
        const steps = Math.min(Math.abs(diff), 20);
        const increment = diff / steps;
        let step = 0;

        const animate = () => {
            step++;
            const value = step === steps ? newValue : Math.round(current + increment * step);
            el.textContent = value.toLocaleString();
            if (step < steps) requestAnimationFrame(animate);
        };
        requestAnimationFrame(animate);
    }

    addAlert(alertData, animate = true) {
        // Check for duplicates
        if (this.alerts.find(a => a.id === alertData.id)) return;

        this.alerts.unshift(alertData);
        if (this.alerts.length > 100) this.alerts.pop();

        // Update attack counts
        const type = alertData.attack_type || 'Unknown';
        if (type in this.attackCounts) {
            this.attackCounts[type]++;
        } else {
            this.attackCounts['Unknown']++;
        }
        this.updateAttackCounts();
        this.renderAlerts();
    }


    renderAlerts() {
        const container = document.getElementById('alertsList');
        const filter = document.getElementById('severityFilter').value;

        let filtered = this.alerts;
        if (filter) {
            filtered = this.alerts.filter(a => a.severity === filter);
        }

        if (filtered.length === 0) {
            container.innerHTML = `
                <div class="empty-state">
                    <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" opacity="0.4">
                        <path d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z"/>
                    </svg>
                    <p>No alerts detected. System monitoring active.</p>
                </div>`;
            return;
        }

        container.innerHTML = filtered.slice(0, 50).map(alert => `
            <div class="alert-item ${escapeHtml(alert.severity)}" data-id="${escapeHtml(alert.id)}">
                <span class="alert-severity ${escapeHtml(alert.severity)}">${escapeHtml(alert.severity)}</span>
                <div class="alert-content">
                    <div class="alert-title">${escapeHtml(alert.attack_type)} Attack</div>
                    <div class="alert-meta">
                        ${escapeHtml(alert.src_ip)}:${escapeHtml(alert.src_port)} → ${escapeHtml(alert.dst_ip)}:${escapeHtml(alert.dst_port)}
                        | ${new Date(alert.timestamp).toLocaleTimeString()}
                        | ${(alert.confidence * 100).toFixed(1)}%
                    </div>
                </div>
            </div>
        `).join('');
    }

    updateAttackCounts() {
        document.getElementById('dosCount').textContent = this.attackCounts.DoS;
        document.getElementById('probeCount').textContent = this.attackCounts.Probe;
        document.getElementById('r2lCount').textContent = this.attackCounts.R2L;
        document.getElementById('u2rCount').textContent = this.attackCounts.U2R;
        document.getElementById('unknownCount').textContent = this.attackCounts.Unknown;
    }


    updateTrafficTable(data) {
        const tbody = document.getElementById('trafficTableBody');
        if (!data || data.length === 0) return;

        const rows = data.slice(0, 10).map(item => `
            <tr>
                <td>${new Date(item.timestamp).toLocaleTimeString()}</td>
                <td>${escapeHtml(item.src_ip)}</td>
                <td>${escapeHtml(item.dst_ip)}</td>
                <td>${escapeHtml(item.protocol)}</td>
                <td><span class="status-badge ${item.is_threat ? 'threat' : 'safe'}">
                    ${item.is_threat ? escapeHtml(item.attack_type) : 'Normal'}
                </span></td>
            </tr>
        `).join('');

        tbody.innerHTML = rows;
    }

    // --- Chart ---
    initChart() {
        this.canvas = document.getElementById('trafficCanvas');
        if (!this.canvas) return;
        this.ctx = this.canvas.getContext('2d');
        this.drawChart();
    }

    updateChartData(data) {
        const now = new Date().toLocaleTimeString();
        const normalCount = data.filter(d => !d.is_threat).length;
        const threatCount = data.filter(d => d.is_threat).length;

        this.chartData.labels.push(now);
        this.chartData.normal.push(normalCount);
        this.chartData.threats.push(threatCount);

        if (this.chartData.labels.length > this.maxChartPoints) {
            this.chartData.labels.shift();
            this.chartData.normal.shift();
            this.chartData.threats.shift();
        }

        this.drawChart();
    }

    drawChart() {
        if (!this.ctx) return;
        const { canvas, ctx } = this;
        const rect = canvas.parentElement.getBoundingClientRect();
        canvas.width = rect.width - 32;
        canvas.height = rect.height - 32;

        const w = canvas.width;
        const h = canvas.height;
        const padding = { top: 10, right: 10, bottom: 20, left: 30 };

        ctx.clearRect(0, 0, w, h);

        const data = this.chartData;
        if (data.labels.length < 2) return;

        const allValues = [...data.normal, ...data.threats];
        const maxVal = Math.max(...allValues, 1);
        const plotW = w - padding.left - padding.right;
        const plotH = h - padding.top - padding.bottom;
        const stepX = plotW / (data.labels.length - 1);

        // Draw grid
        ctx.strokeStyle = '#2a2f45';
        ctx.lineWidth = 0.5;
        for (let i = 0; i <= 4; i++) {
            const y = padding.top + (plotH / 4) * i;
            ctx.beginPath();
            ctx.moveTo(padding.left, y);
            ctx.lineTo(w - padding.right, y);
            ctx.stroke();
        }

        // Draw normal traffic line
        this.drawLine(ctx, data.normal, maxVal, padding, plotW, plotH, stepX, '#6366f1', 0.2);
        // Draw threats line
        this.drawLine(ctx, data.threats, maxVal, padding, plotW, plotH, stepX, '#ef4444', 0.3);
    }


    drawLine(ctx, data, maxVal, padding, plotW, plotH, stepX, color, fillOpacity) {
        if (data.length < 2) return;

        ctx.beginPath();
        ctx.strokeStyle = color;
        ctx.lineWidth = 2;
        ctx.lineJoin = 'round';

        data.forEach((val, i) => {
            const x = padding.left + i * stepX;
            const y = padding.top + plotH - (val / maxVal) * plotH;
            if (i === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
        });
        ctx.stroke();

        // Fill area
        const lastX = padding.left + (data.length - 1) * stepX;
        ctx.lineTo(lastX, padding.top + plotH);
        ctx.lineTo(padding.left, padding.top + plotH);
        ctx.closePath();
        ctx.fillStyle = color.replace(')', `, ${fillOpacity})`).replace('rgb', 'rgba');
        ctx.globalAlpha = fillOpacity;
        ctx.fill();
        ctx.globalAlpha = 1;
    }

    // --- Event Listeners ---
    setupEventListeners() {
        document.getElementById('severityFilter').addEventListener('change', () => {
            this.renderAlerts();
        });

        // Alert click to acknowledge
        document.getElementById('alertsList').addEventListener('click', (e) => {
            const alertItem = e.target.closest('.alert-item');
            if (alertItem) {
                const id = alertItem.dataset.id;
                this.acknowledgeAlert(id);
            }
        });
    }

    async acknowledgeAlert(alertId) {
        try {
            await fetch(`/api/alerts/${alertId}/acknowledge`, { method: 'POST' });
            this.alerts = this.alerts.filter(a => a.id !== alertId);
            this.renderAlerts();
        } catch (e) { /* Ignore */ }
    }
}

// Initialize dashboard
document.addEventListener('DOMContentLoaded', () => {
    window.dashboard = new IDSDashboard();
});
