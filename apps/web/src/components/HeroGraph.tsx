import { useEffect, useRef } from 'react';

/**
 * Bespoke animated "infrastructure constellation" — a living network graph that
 * mirrors what TRACE actually does (correlating fraud infrastructure). Canvas-
 * rendered, cyan with amber "flagged" nodes, a slow drift + a periodic scan ring.
 * Respects prefers-reduced-motion (renders a single static frame).
 */
type Node = { x: number; y: number; r: number; flagged: boolean; hub: boolean; phase: number };

export function HeroGraph() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let raf = 0;
    let w = 0;
    let h = 0;
    let dpr = 1;

    // Deterministic-ish layout generated once: a hub + loose satellite clusters.
    const nodes: Node[] = [];
    const edges: Array<[number, number]> = [];

    function build() {
      nodes.length = 0;
      edges.length = 0;
      nodes.push({ x: 0.5, y: 0.52, r: 7, flagged: false, hub: true, phase: 0 });
      const rings = [
        { count: 6, rad: 0.22 },
        { count: 10, rad: 0.4 },
      ];
      let idx = 1;
      rings.forEach((ring, ri) => {
        for (let i = 0; i < ring.count; i++) {
          const a = (i / ring.count) * Math.PI * 2 + ri * 0.5;
          const jitter = 0.04;
          nodes.push({
            x: 0.5 + Math.cos(a) * (ring.rad + (Math.sin(i * 3.3) * jitter)),
            y: 0.52 + Math.sin(a) * (ring.rad + (Math.cos(i * 2.1) * jitter)) * 0.92,
            r: ri === 0 ? 4.5 : 3.4,
            flagged: (i * 7 + ri) % 9 === 0,
            hub: false,
            phase: (i * 1.7 + ri) % (Math.PI * 2),
          });
          edges.push([0, idx]); // connect to hub
          if (ri === 1 && i % 2 === 0) edges.push([idx - 6 >= 1 ? idx - 6 : 1, idx]); // cross links
          idx++;
        }
      });
      // a few inter-satellite links for texture
      edges.push([1, 7], [3, 10], [5, 13], [2, 12], [4, 15]);
    }

    function resize() {
      const rect = canvas!.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = rect.width;
      h = rect.height;
      canvas!.width = Math.max(1, Math.floor(w * dpr));
      canvas!.height = Math.max(1, Math.floor(h * dpr));
      ctx!.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    const CYAN = '56, 189, 248';
    const AMBER = '245, 165, 36';

    function px(n: Node) {
      return { x: n.x * w, y: n.y * h };
    }

    function frame(t: number) {
      ctx!.clearRect(0, 0, w, h);
      const time = t / 1000;

      // edges
      for (const [a, b] of edges) {
        const pa = px(nodes[a]);
        const pb = px(nodes[b]);
        const grad = ctx!.createLinearGradient(pa.x, pa.y, pb.x, pb.y);
        grad.addColorStop(0, `rgba(${CYAN}, 0.26)`);
        grad.addColorStop(1, `rgba(${CYAN}, 0.05)`);
        ctx!.strokeStyle = grad;
        ctx!.lineWidth = 1;
        ctx!.beginPath();
        ctx!.moveTo(pa.x, pa.y);
        ctx!.lineTo(pb.x, pb.y);
        ctx!.stroke();
      }

      // traveling pulses along a few edges
      if (!reduce) {
        for (let i = 0; i < edges.length; i += 3) {
          const [a, b] = edges[i];
          const pa = px(nodes[a]);
          const pb = px(nodes[b]);
          const prog = (time * 0.35 + i * 0.13) % 1;
          const x = pa.x + (pb.x - pa.x) * prog;
          const y = pa.y + (pb.y - pa.y) * prog;
          ctx!.fillStyle = `rgba(${CYAN}, ${0.5 * (1 - Math.abs(prog - 0.5) * 2)})`;
          ctx!.beginPath();
          ctx!.arc(x, y, 1.6, 0, Math.PI * 2);
          ctx!.fill();
        }
      }

      // periodic scan ring from the hub
      if (!reduce) {
        const hub = px(nodes[0]);
        const period = 4.5;
        const ph = (time % period) / period;
        const maxR = Math.min(w, h) * 0.46;
        ctx!.strokeStyle = `rgba(${CYAN}, ${0.22 * (1 - ph)})`;
        ctx!.lineWidth = 1.2;
        ctx!.beginPath();
        ctx!.arc(hub.x, hub.y, ph * maxR, 0, Math.PI * 2);
        ctx!.stroke();
      }

      // nodes
      for (const n of nodes) {
        const p = px(n);
        const breathe = reduce ? 0 : Math.sin(time * 1.6 + n.phase) * 0.6;
        const color = n.flagged ? AMBER : CYAN;
        const rr = n.r + (n.flagged ? breathe : breathe * 0.4);
        // glow
        const glow = ctx!.createRadialGradient(p.x, p.y, 0, p.x, p.y, rr * 3.4);
        glow.addColorStop(0, `rgba(${color}, ${n.flagged ? 0.5 : 0.32})`);
        glow.addColorStop(1, `rgba(${color}, 0)`);
        ctx!.fillStyle = glow;
        ctx!.beginPath();
        ctx!.arc(p.x, p.y, rr * 3.4, 0, Math.PI * 2);
        ctx!.fill();
        // core
        ctx!.fillStyle = n.hub ? '#DFF3FE' : `rgba(${color}, 0.95)`;
        ctx!.beginPath();
        ctx!.arc(p.x, p.y, rr, 0, Math.PI * 2);
        ctx!.fill();
        // ring on hub
        if (n.hub) {
          ctx!.strokeStyle = `rgba(${CYAN}, 0.9)`;
          ctx!.lineWidth = 1.5;
          ctx!.beginPath();
          ctx!.arc(p.x, p.y, rr + 4, 0, Math.PI * 2);
          ctx!.stroke();
        }
      }

      if (!reduce) raf = requestAnimationFrame(frame);
    }

    build();
    resize();
    const ro = new ResizeObserver(() => {
      resize();
      if (reduce) frame(0);
    });
    ro.observe(canvas);
    if (reduce) frame(0);
    else raf = requestAnimationFrame(frame);

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, []);

  return <canvas ref={canvasRef} className="hero-graph-canvas" aria-hidden />;
}
