/**
 * Circuit Board Animated Background
 * Renders animated circuit traces with glowing nodes and traveling data packets
 * on a full-screen canvas behind the main UI.
 */

export class CircuitBackground {
  constructor(container) {
    this.canvas = document.createElement('canvas');
    this.canvas.className = 'circuit-canvas';
    this.ctx = this.canvas.getContext('2d');
    container.prepend(this.canvas);

    this.nodes = [];
    this.traces = [];
    this.packets = [];
    this.animationId = null;

    this._resize();
    this._generateCircuit();
    this._animate();

    window.addEventListener('resize', () => {
      this._resize();
      this._generateCircuit();
    });
  }

  /** Resize canvas to fill the viewport */
  _resize() {
    this.width = this.canvas.width = window.innerWidth;
    this.height = this.canvas.height = window.innerHeight;
  }

  /** Generate random circuit nodes and traces */
  _generateCircuit() {
    this.nodes = [];
    this.traces = [];

    const spacing = 80;
    const cols = Math.ceil(this.width / spacing) + 1;
    const rows = Math.ceil(this.height / spacing) + 1;

    // Create grid-snapped nodes with some randomness
    for (let i = 0; i < cols; i++) {
      for (let j = 0; j < rows; j++) {
        if (Math.random() > 0.35) continue;
        this.nodes.push({
          x: i * spacing + (Math.random() - 0.5) * 20,
          y: j * spacing + (Math.random() - 0.5) * 20,
          radius: Math.random() * 2 + 1.5,
          pulsePhase: Math.random() * Math.PI * 2,
          pulseSpeed: 0.01 + Math.random() * 0.02,
          color: this._randomColor(),
        });
      }
    }

    // Connect nearby nodes with traces (Manhattan-style)
    for (let i = 0; i < this.nodes.length; i++) {
      for (let j = i + 1; j < this.nodes.length; j++) {
        const a = this.nodes[i];
        const b = this.nodes[j];
        const dist = Math.hypot(a.x - b.x, a.y - b.y);
        if (dist < spacing * 1.8 && Math.random() > 0.5) {
          // Create Manhattan-style (right-angle) trace
          const midX = Math.random() > 0.5 ? b.x : a.x;
          const midY = Math.random() > 0.5 ? a.y : b.y;
          this.traces.push({
            points: [
              { x: a.x, y: a.y },
              { x: midX, y: midY },
              { x: b.x, y: b.y },
            ],
            color: a.color,
            width: Math.random() * 0.6 + 0.3,
          });
        }
      }
    }

    // Initialize data packets
    this.packets = [];
    const packetCount = Math.min(this.traces.length, 15);
    for (let i = 0; i < packetCount; i++) {
      this._spawnPacket();
    }
  }

  /** Spawn a new data packet on a random trace */
  _spawnPacket() {
    if (this.traces.length === 0) return;
    const trace = this.traces[Math.floor(Math.random() * this.traces.length)];
    this.packets.push({
      trace,
      progress: 0,
      speed: 0.003 + Math.random() * 0.006,
      size: 2 + Math.random() * 2,
      color: trace.color,
    });
  }

  /** Get a random neon color */
  _randomColor() {
    const colors = [
      'rgba(0, 240, 255, ALPHA)',   // cyan
      'rgba(180, 0, 255, ALPHA)',   // purple
      'rgba(0, 255, 136, ALPHA)',   // green
      'rgba(255, 0, 170, ALPHA)',   // pink
    ];
    return colors[Math.floor(Math.random() * colors.length)];
  }

  /** Interpolate position along a trace path */
  _getPositionOnTrace(trace, progress) {
    const points = trace.points;
    const totalSegments = points.length - 1;
    const segIndex = Math.min(Math.floor(progress * totalSegments), totalSegments - 1);
    const segProgress = (progress * totalSegments) - segIndex;

    const a = points[segIndex];
    const b = points[segIndex + 1];
    return {
      x: a.x + (b.x - a.x) * segProgress,
      y: a.y + (b.y - a.y) * segProgress,
    };
  }

  /** Main animation loop */
  _animate() {
    this.ctx.clearRect(0, 0, this.width, this.height);

    // Draw traces
    for (const trace of this.traces) {
      this.ctx.beginPath();
      this.ctx.moveTo(trace.points[0].x, trace.points[0].y);
      for (let i = 1; i < trace.points.length; i++) {
        this.ctx.lineTo(trace.points[i].x, trace.points[i].y);
      }
      this.ctx.strokeStyle = trace.color.replace('ALPHA', '0.12');
      this.ctx.lineWidth = trace.width;
      this.ctx.stroke();
    }

    // Draw nodes
    for (const node of this.nodes) {
      node.pulsePhase += node.pulseSpeed;
      const pulse = 0.4 + Math.sin(node.pulsePhase) * 0.3;
      const glowSize = node.radius + Math.sin(node.pulsePhase) * 1.5;

      // Glow
      this.ctx.beginPath();
      this.ctx.arc(node.x, node.y, glowSize * 3, 0, Math.PI * 2);
      this.ctx.fillStyle = node.color.replace('ALPHA', `${pulse * 0.08}`);
      this.ctx.fill();

      // Core
      this.ctx.beginPath();
      this.ctx.arc(node.x, node.y, node.radius, 0, Math.PI * 2);
      this.ctx.fillStyle = node.color.replace('ALPHA', `${pulse}`);
      this.ctx.fill();
    }

    // Update and draw packets
    for (let i = this.packets.length - 1; i >= 0; i--) {
      const packet = this.packets[i];
      packet.progress += packet.speed;

      if (packet.progress >= 1) {
        this.packets.splice(i, 1);
        this._spawnPacket();
        continue;
      }

      const pos = this._getPositionOnTrace(packet.trace, packet.progress);

      // Packet glow
      const gradient = this.ctx.createRadialGradient(
        pos.x, pos.y, 0, pos.x, pos.y, packet.size * 4
      );
      gradient.addColorStop(0, packet.color.replace('ALPHA', '0.6'));
      gradient.addColorStop(1, packet.color.replace('ALPHA', '0'));

      this.ctx.beginPath();
      this.ctx.arc(pos.x, pos.y, packet.size * 4, 0, Math.PI * 2);
      this.ctx.fillStyle = gradient;
      this.ctx.fill();

      // Packet core
      this.ctx.beginPath();
      this.ctx.arc(pos.x, pos.y, packet.size, 0, Math.PI * 2);
      this.ctx.fillStyle = packet.color.replace('ALPHA', '0.9');
      this.ctx.fill();
    }

    this.animationId = requestAnimationFrame(() => this._animate());
  }

  /** Clean up resources */
  destroy() {
    if (this.animationId) {
      cancelAnimationFrame(this.animationId);
    }
    this.canvas.remove();
  }
}
