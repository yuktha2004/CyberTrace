
import { useEffect, useRef } from "react";

export default function ThreatBackground() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas.getContext("2d");
    let frameId;
    let width = 0;
    let height = 0;
    let points = [];
    let time = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      points = Array.from({ length: 95 }, (_, index) => ({
        x: Math.random() * width,
        y: Math.random() * height,
        phase: Math.random() * Math.PI * 2,
        speed: 0.15 + Math.random() * 0.45,
        size: 0.6 + Math.random() * 1.4,
        group: index % 4,
      }));
    };

    const draw = () => {
      time += 0.003;
      ctx.clearRect(0, 0, width, height);

      // Deep atmospheric background tint.
      const glow = ctx.createRadialGradient(
        width * 0.66, height * 0.43, 0,
        width * 0.66, height * 0.43, Math.max(width, height) * 0.7
      );
      glow.addColorStop(0, "rgba(16, 75, 100, 0.13)");
      glow.addColorStop(0.55, "rgba(8, 29, 45, 0.08)");
      glow.addColorStop(1, "rgba(3, 7, 13, 0)");
      ctx.fillStyle = glow;
      ctx.fillRect(0, 0, width, height);

      // Subtle globe arcs.
      const cx = width * 0.68;
      const cy = height * 0.47;
      const radius = Math.min(width * 0.33, height * 0.42);

      ctx.save();
      ctx.translate(cx, cy);
      ctx.strokeStyle = "rgba(62, 153, 185, 0.11)";
      ctx.lineWidth = 0.7;

      for (let i = 0; i < 8; i++) {
        ctx.beginPath();
        ctx.ellipse(
          0, 0,
          radius,
          radius * (0.22 + i * 0.09),
          Math.sin(time + i) * 0.08,
          0, Math.PI * 2
        );
        ctx.stroke();
      }

      for (let i = 0; i < 9; i++) {
        ctx.beginPath();
        ctx.ellipse(
          0, 0,
          radius * (0.2 + i * 0.1),
          radius,
          time * 0.025,
          0, Math.PI * 2
        );
        ctx.stroke();
      }
      ctx.restore();

      // Slowly drifting network nodes.
      points.forEach((point) => {
        point.y -= point.speed * 0.16;
        point.x += Math.sin(time * 2 + point.phase) * 0.12;

        if (point.y < -5) {
          point.y = height + 5;
          point.x = Math.random() * width;
        }

        for (let i = 0; i < points.length; i++) {
          if (i <= points.indexOf(point)) continue;
          const other = points[i];
          const dx = point.x - other.x;
          const dy = point.y - other.y;
          const distance = Math.sqrt(dx * dx + dy * dy);

          if (distance < 105) {
            const alpha = (1 - distance / 105) * 0.13;
            ctx.beginPath();
            ctx.moveTo(point.x, point.y);
            ctx.lineTo(other.x, other.y);
            ctx.strokeStyle = `rgba(73, 169, 194, ${alpha})`;
            ctx.lineWidth = 0.6;
            ctx.stroke();
          }
        }
      });

      // Soft node highlights and occasional amber markers.
      points.forEach((point, index) => {
        const pulse = 0.45 + 0.25 * Math.sin(time * 2 + point.phase);
        const isAmber = index % 19 === 0;
        ctx.beginPath();
        ctx.arc(point.x, point.y, point.size, 0, Math.PI * 2);
        ctx.fillStyle = isAmber
          ? `rgba(211, 170, 105, ${pulse})`
          : `rgba(102, 202, 220, ${pulse})`;
        ctx.fill();
      });

      // Sparse moving data signals.
      for (let i = 0; i < 7; i++) {
        const p = points[(i * 13 + Math.floor(time * 8)) % points.length];
        const trail = 13 + (i % 3) * 8;
        const gradient = ctx.createLinearGradient(
          p.x, p.y, p.x + trail, p.y - trail
        );
        gradient.addColorStop(0, "rgba(87, 216, 225, 0)");
        gradient.addColorStop(1, "rgba(87, 216, 225, 0.55)");
        ctx.beginPath();
        ctx.moveTo(p.x, p.y);
        ctx.lineTo(p.x + trail, p.y - trail);
        ctx.strokeStyle = gradient;
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      frameId = requestAnimationFrame(draw);
    };

    resize();
    draw();
    window.addEventListener("resize", resize);

    return () => {
      cancelAnimationFrame(frameId);
      window.removeEventListener("resize", resize);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      className="threat-background-canvas"
      aria-hidden="true"
    />
  );
}
