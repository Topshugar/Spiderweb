import { Maximize2, ZoomIn, ZoomOut } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import type { WebEdge, WebNode } from '../types/spiderweb';

interface SpiderWebCanvasProps {
  nodes: WebNode[];
  edges: WebEdge[];
  selectedNodeId: string | null;
  onSelectNode: (node: WebNode) => void;
  isScanning: boolean;
}

interface SimNode extends WebNode {
  x: number;
  y: number;
  vx: number;
  vy: number;
  targetRadius: number;
  angle: number;
}

function getNodeColor(node: WebNode): string {
  if (node.severity === 'critical') return '#FF4D6D';
  if (node.severity === 'warning') return '#F59E0B';
  if (node.type === 'subdomain' || node.type === 'script') return '#8B5CF6';
  return '#00F5D4';
}

function getEdgeColor(edge: WebEdge): string {
  if (edge.status === 'alert') return '#FF4D6D';
  if (edge.status === 'degraded') return '#F59E0B';
  return edge.silkType === 'anchor' ? '#00F5D4' : edge.silkType === 'sticky' ? '#8B5CF6' : '#00F5D4';
}

export function SpiderWebCanvas({
  nodes,
  edges,
  selectedNodeId,
  onSelectNode,
  isScanning,
}: SpiderWebCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  const simNodesRef = useRef<SimNode[]>([]);
  const transformRef = useRef({ x: 0, y: 0, scale: 1 });
  const dragStateRef = useRef<{
    mode: 'none' | 'pan' | 'node';
    nodeId: string | null;
    startX: number;
    startY: number;
    lastX: number;
    lastY: number;
    moved: boolean;
    pinchDist: number | null;
  }>({
    mode: 'none',
    nodeId: null,
    startX: 0,
    startY: 0,
    lastX: 0,
    lastY: 0,
    moved: false,
    pinchDist: null,
  });

  const [zoomPct, setZoomPct] = useState(100);

  // Initialize radial spider-web coordinates when node list changes
  useEffect(() => {
    const outerNodes = nodes.filter((n) => n.type !== 'root');
    const totalOuter = Math.max(1, outerNodes.length);

    let outerIdx = 0;
    const mapped: SimNode[] = nodes.map((n) => {
      if (n.type === 'root') {
        return { ...n, x: 0, y: 0, vx: 0, vy: 0, targetRadius: 0, angle: 0 };
      }
      const angle = (outerIdx / totalOuter) * Math.PI * 2 - Math.PI / 2;
      outerIdx += 1;
      const ring = n.type === 'certificate' || n.type === 'exposed_check' ? 145 : n.type === 'subdomain' || n.type === 'script' ? 250 : 195;
      return {
        ...n,
        x: Math.cos(angle) * ring,
        y: Math.sin(angle) * ring,
        vx: 0,
        vy: 0,
        targetRadius: ring,
        angle,
      };
    });

    simNodesRef.current = mapped;
    transformRef.current = { x: 0, y: 0, scale: 1 };
    setZoomPct(100);
  }, [nodes]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const container = containerRef.current;
    if (!canvas || !container) return;

    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let frameId = 0;
    let t = 0;

    const resize = () => {
      const rect = container.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.max(300, Math.floor(rect.width * dpr));
      canvas.height = Math.max(360, Math.floor(rect.height * dpr));
      canvas.style.width = `${rect.width}px`;
      canvas.style.height = `${rect.height}px`;
    };

    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(container);

    const tick = () => {
      t += prefersReducedMotion ? 0 : 0.018;
      const ctx = canvas.getContext('2d');
      if (!ctx) return;

      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const width = canvas.width / dpr;
      const height = canvas.height / dpr;

      const simNodes = simNodesRef.current;
      const nodeMap = new Map<string, SimNode>();
      for (const n of simNodes) nodeMap.set(n.id, n);

      // Gentle spider-web physics spring settling
      for (const n of simNodes) {
        if (dragStateRef.current.mode === 'node' && dragStateRef.current.nodeId === n.id) continue;
        if (n.type === 'root') {
          n.vx += (0 - n.x) * 0.08;
          n.vy += (0 - n.y) * 0.08;
        } else {
          const anchorX = Math.cos(n.angle) * n.targetRadius;
          const anchorY = Math.sin(n.angle) * n.targetRadius;
          n.vx += (anchorX - n.x) * 0.035;
          n.vy += (anchorY - n.y) * 0.035;

          // Subtle node-node repulsion
          for (const other of simNodes) {
            if (other.id === n.id) continue;
            const dx = n.x - other.x;
            const dy = n.y - other.y;
            const distSq = dx * dx + dy * dy;
            if (distSq > 0.1 && distSq < 6400) {
              const force = (80 - Math.sqrt(distSq)) * 0.012;
              const dist = Math.sqrt(distSq);
              n.vx += (dx / dist) * force;
              n.vy += (dy / dist) * force;
            }
          }
        }
        n.vx *= 0.84;
        n.vy *= 0.84;
        n.x += n.vx;
        n.y += n.vy;
      }

      ctx.save();
      ctx.scale(dpr, dpr);
      ctx.clearRect(0, 0, width, height);

      // Background obsidian fill
      ctx.fillStyle = '#0A0D12';
      ctx.fillRect(0, 0, width, height);

      const { x: panX, y: panY, scale } = transformRef.current;
      ctx.translate(width / 2 + panX, height / 2 + panY);
      ctx.scale(scale, scale);

      // Concentric spider-web silk guide rings
      const rings = [110, 185, 260];
      ctx.strokeStyle = 'rgba(30, 41, 59, 0.55)';
      ctx.lineWidth = 1;
      for (const r of rings) {
        ctx.beginPath();
        ctx.arc(0, 0, r, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Draw silk edges and animated vibration particles
      for (let i = 0; i < edges.length; i++) {
        const edge = edges[i];
        const src = nodeMap.get(edge.source);
        const dst = nodeMap.get(edge.target);
        if (!src || !dst) continue;

        const color = getEdgeColor(edge);
        ctx.strokeStyle = color === '#FF4D6D' ? 'rgba(255, 77, 109, 0.55)' : color === '#F59E0B' ? 'rgba(245, 158, 11, 0.45)' : color === '#8B5CF6' ? 'rgba(139, 92, 246, 0.4)' : 'rgba(0, 245, 212, 0.35)';
        ctx.lineWidth = edge.status === 'alert' ? 1.8 : 1.25;
        ctx.beginPath();
        ctx.moveTo(src.x, src.y);
        ctx.lineTo(dst.x, dst.y);
        ctx.stroke();

        // Traveling vibration particle along silk strand
        if (!prefersReducedMotion) {
          const speed = isScanning ? 0.95 : 0.38;
          const progress = ((t * speed + i * 0.23) % 1 + 1) % 1;
          const px = src.x + (dst.x - src.x) * progress;
          const py = src.y + (dst.y - src.y) * progress;
          ctx.fillStyle = color;
          ctx.beginPath();
          ctx.arc(px, py, isScanning ? 2.8 : 2.1, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // Draw nodes
      for (const n of simNodes) {
        const color = getNodeColor(n);
        const isRoot = n.type === 'root';
        const isSelected = n.id === selectedNodeId;
        const radius = isRoot ? 22 : 11;

        // Active scan pulse around central spider node
        if (isRoot && isScanning && !prefersReducedMotion) {
          const pulseRadius = 26 + ((t * 28) % 34);
          const alpha = Math.max(0, 1 - (pulseRadius - 26) / 34) * 0.55;
          ctx.strokeStyle = `rgba(0, 245, 212, ${alpha.toFixed(2)})`;
          ctx.lineWidth = 1.6;
          ctx.beginPath();
          ctx.arc(n.x, n.y, pulseRadius, 0, Math.PI * 2);
          ctx.stroke();
        }

        if (isSelected) {
          ctx.strokeStyle = '#F1F5F9';
          ctx.lineWidth = 2;
          ctx.beginPath();
          ctx.arc(n.x, n.y, radius + 5, 0, Math.PI * 2);
          ctx.stroke();
        }

        // Node body
        ctx.fillStyle = '#111620';
        ctx.strokeStyle = color;
        ctx.lineWidth = isRoot ? 2.5 : 1.8;
        ctx.beginPath();
        ctx.arc(n.x, n.y, radius, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();

        // Inner core dot
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(n.x, n.y, isRoot ? 7 : 3.6, 0, Math.PI * 2);
        ctx.fill();

        // Clean label
        ctx.font = isRoot ? '600 12px "Plus Jakarta Sans", sans-serif' : '500 11px "JetBrains Mono", monospace';
        ctx.textAlign = 'center';
        ctx.fillStyle = isSelected ? '#FFFFFF' : '#E2E8F0';
        const displayLabel = n.label.length > 26 ? `${n.label.slice(0, 24)}…` : n.label;
        ctx.fillText(displayLabel, n.x, n.y + radius + 16);
      }

      ctx.restore();
      frameId = requestAnimationFrame(tick);
    };

    frameId = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(frameId);
      ro.disconnect();
    };
  }, [edges, selectedNodeId, isScanning]);

  const toWorld = (clientX: number, clientY: number) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    const { x: panX, y: panY, scale } = transformRef.current;
    const cx = clientX - rect.left - rect.width / 2 - panX;
    const cy = clientY - rect.top - rect.height / 2 - panY;
    return { x: cx / scale, y: cy / scale };
  };

  const findHitNode = (wx: number, wy: number): SimNode | null => {
    for (let i = simNodesRef.current.length - 1; i >= 0; i--) {
      const n = simNodesRef.current[i];
      const hitRadius = n.type === 'root' ? 28 : 22; // Generous >=44px touch target
      const dx = wx - n.x;
      const dy = wy - n.y;
      if (dx * dx + dy * dy <= hitRadius * hitRadius) {
        return n;
      }
    }
    return null;
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    e.currentTarget.setPointerCapture(e.pointerId);
    const world = toWorld(e.clientX, e.clientY);
    const hit = findHitNode(world.x, world.y);
    dragStateRef.current = {
      mode: hit ? 'node' : 'pan',
      nodeId: hit?.id ?? null,
      startX: e.clientX,
      startY: e.clientY,
      lastX: e.clientX,
      lastY: e.clientY,
      moved: false,
      pinchDist: null,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const ds = dragStateRef.current;
    if (ds.mode === 'none') return;
    const dx = e.clientX - ds.lastX;
    const dy = e.clientY - ds.lastY;
    if (Math.hypot(e.clientX - ds.startX, e.clientY - ds.startY) > 5) {
      ds.moved = true;
    }
    ds.lastX = e.clientX;
    ds.lastY = e.clientY;

    if (ds.mode === 'pan') {
      transformRef.current.x += dx;
      transformRef.current.y += dy;
    } else if (ds.mode === 'node' && ds.nodeId) {
      const n = simNodesRef.current.find((item) => item.id === ds.nodeId);
      if (n) {
        n.x += dx / transformRef.current.scale;
        n.y += dy / transformRef.current.scale;
        n.vx = 0;
        n.vy = 0;
      }
    }
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const ds = dragStateRef.current;
    if (!ds.moved) {
      const world = toWorld(e.clientX, e.clientY);
      const hit = findHitNode(world.x, world.y);
      if (hit) onSelectNode(hit);
    }
    dragStateRef.current.mode = 'none';
    dragStateRef.current.nodeId = null;
  };

  const handleTouchMove = (e: React.TouchEvent<HTMLCanvasElement>) => {
    if (e.touches.length === 2) {
      const t1 = e.touches[0];
      const t2 = e.touches[1];
      const dist = Math.hypot(t1.clientX - t2.clientX, t1.clientY - t2.clientY);
      const prev = dragStateRef.current.pinchDist;
      if (prev && prev > 0) {
        const factor = dist / prev;
        const nextScale = Math.min(2.4, Math.max(0.55, transformRef.current.scale * factor));
        transformRef.current.scale = nextScale;
        setZoomPct(Math.round(nextScale * 100));
      }
      dragStateRef.current.pinchDist = dist;
    }
  };

  const handleTouchEnd = () => {
    dragStateRef.current.pinchDist = null;
  };

  const adjustZoom = (delta: number) => {
    const next = Math.min(2.4, Math.max(0.55, transformRef.current.scale + delta));
    transformRef.current.scale = next;
    setZoomPct(Math.round(next * 100));
  };

  const resetView = () => {
    transformRef.current = { x: 0, y: 0, scale: 1 };
    setZoomPct(100);
  };

  return (
    <div ref={containerRef} className="relative h-[430px] w-full overflow-hidden rounded-xl border border-[#1E293B] bg-[#0A0D12] md:h-[560px]">
      <canvas
        ref={canvasRef}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onTouchMove={handleTouchMove}
        onTouchEnd={handleTouchEnd}
        onWheel={(e) => {
          e.preventDefault();
          adjustZoom(e.deltaY < 0 ? 0.1 : -0.1);
        }}
        className="block h-full w-full cursor-grab touch-none active:cursor-grabbing"
      />

      {/* Top-left minimal legend */}
      <div className="pointer-events-none absolute left-4 top-4 flex flex-wrap items-center gap-4 text-xs text-[#94A3B8]">
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#00F5D4]" />
          Healthy Silk
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#8B5CF6]" />
          Subdomain / Script
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#F59E0B]" />
          Warning
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-full bg-[#FF4D6D]" />
          Tripwire Alert
        </span>
      </div>

      {/* Bottom-right zoom controls */}
      <div className="absolute bottom-4 right-4 flex items-center gap-1 rounded-lg border border-[#1E293B] bg-[#111620]/90 p-1 backdrop-blur-sm">
        <button
          type="button"
          onClick={() => adjustZoom(-0.15)}
          aria-label="Zoom out"
          className="flex h-9 w-9 items-center justify-center rounded-md text-[#94A3B8] hover:bg-[#161D2A] hover:text-[#F1F5F9]"
        >
          <ZoomOut className="h-4 w-4" />
        </button>
        <span className="w-11 text-center font-mono text-xs tabular-nums text-[#CBD5E1]">{zoomPct}%</span>
        <button
          type="button"
          onClick={() => adjustZoom(0.15)}
          aria-label="Zoom in"
          className="flex h-9 w-9 items-center justify-center rounded-md text-[#94A3B8] hover:bg-[#161D2A] hover:text-[#F1F5F9]"
        >
          <ZoomIn className="h-4 w-4" />
        </button>
        <button
          type="button"
          onClick={resetView}
          aria-label="Reset camera"
          className="flex h-9 w-9 items-center justify-center rounded-md text-[#94A3B8] hover:bg-[#161D2A] hover:text-[#F1F5F9]"
        >
          <Maximize2 className="h-4 w-4" />
        </button>
      </div>
    </div>
  );
}
