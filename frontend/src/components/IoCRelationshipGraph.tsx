import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Network,
  Globe,
  Link as LinkIcon,
  FileCode,
  Mail,
  ShieldAlert,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Info,
  ExternalLink,
  Filter,
  CheckCircle2,
  AlertTriangle,
} from 'lucide-react';
import { IoCRelationshipGraphOut, GraphNode, GraphEdge, GraphNodeType } from '../types';
import { getThreatRelationshipGraph } from '../services/api';
import { Link } from 'react-router-dom';

interface Props {
  threatId: number;
}

export const IoCRelationshipGraph: React.FC<Props> = ({ threatId }) => {
  const [data, setData] = useState<IoCRelationshipGraphOut | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Selected item for the Evidence Inspector panel
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);

  // Filters
  const [activeFilters, setActiveFilters] = useState<Record<GraphNodeType, boolean>>({
    IP: true,
    DOMAIN: true,
    URL: true,
    HASH: true,
    EMAIL: true,
    CVE: true,
    CAMPAIGN: true,
  });

  // Zoom & Pan state
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isDragging, setIsDragging] = useState(false);
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });
  const svgRef = useRef<SVGSVGElement | null>(null);

  useEffect(() => {
    let isMounted = true;
    setLoading(true);
    setError(null);

    getThreatRelationshipGraph(threatId)
      .then((res) => {
        if (!isMounted) return;
        setData(res);
        // Default select center node
        const center = res.nodes.find((n) => n.is_center);
        if (center) setSelectedNode(center);
      })
      .catch((err) => {
        if (!isMounted) return;
        setError(
          err.response?.data?.detail || 'Failed to load threat intelligence relationship graph.'
        );
      })
      .finally(() => {
        if (isMounted) setLoading(false);
      });

    return () => {
      isMounted = false;
    };
  }, [threatId]);

  // Filtered nodes and edges
  const visibleNodes = useMemo(() => {
    if (!data) return [];
    return data.nodes.filter((node) => node.is_center || activeFilters[node.node_type]);
  }, [data, activeFilters]);

  const visibleNodeIds = useMemo(() => {
    return new Set(visibleNodes.map((n) => n.id));
  }, [visibleNodes]);

  const visibleEdges = useMemo(() => {
    if (!data) return [];
    return data.edges.filter(
      (edge) => visibleNodeIds.has(edge.source) && visibleNodeIds.has(edge.target)
    );
  }, [data, visibleNodeIds]);

  // Radial Layout computation
  const { nodePositions, width, height } = useMemo(() => {
    const w = 840;
    const h = 500;
    const cx = w / 2;
    const cy = h / 2;
    const positions: Record<string, { x: number; y: number }> = {};

    if (!data || visibleNodes.length === 0) {
      return { nodePositions: positions, width: w, height: h };
    }

    const centerNode = visibleNodes.find((n) => n.is_center) || visibleNodes[0];
    positions[centerNode.id] = { x: cx, y: cy };

    const outerNodes = visibleNodes.filter((n) => n.id !== centerNode.id);
    const count = outerNodes.length;

    if (count > 0) {
      // If we have campaigns, place them on an inner orbit, others on an outer orbit
      const campaigns = outerNodes.filter((n) => n.node_type === 'CAMPAIGN');
      const standard = outerNodes.filter((n) => n.node_type !== 'CAMPAIGN');

      const placeRing = (nodes: GraphNode[], radius: number, offsetAngle = 0) => {
        const step = (2 * Math.PI) / (nodes.length || 1);
        nodes.forEach((n, idx) => {
          const angle = offsetAngle + idx * step;
          positions[n.id] = {
            x: cx + radius * Math.cos(angle),
            y: cy + radius * Math.sin(angle),
          };
        });
      };

      if (campaigns.length > 0 && standard.length > 0) {
        placeRing(campaigns, 150, -Math.PI / 2);
        placeRing(standard, 230, 0);
      } else {
        const radius = count > 6 ? 220 : 170;
        placeRing(outerNodes, radius, -Math.PI / 2);
      }
    }

    return { nodePositions: positions, width: w, height: h };
  }, [data, visibleNodes]);

  // Pan handlers
  const handleMouseDown = (e: React.MouseEvent) => {
    if (e.button !== 0) return;
    setIsDragging(true);
    setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
  };

  const handleMouseMove = (e: React.MouseEvent) => {
    if (!isDragging) return;
    setPan({
      x: e.clientX - dragStart.x,
      y: e.clientY - dragStart.y,
    });
  };

  const handleMouseUp = () => setIsDragging(false);

  const handleWheel = (e: React.WheelEvent) => {
    e.preventDefault();
    const delta = e.deltaY > 0 ? -0.1 : 0.1;
    setZoom((prev) => Math.min(2.5, Math.max(0.4, prev + delta)));
  };

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  // Node styling helper
  const getNodeColor = (type: GraphNodeType, isCenter: boolean) => {
    if (isCenter) return { bg: '#b91c1c', border: '#ef4444', text: '#ffffff' }; // Red for center
    switch (type) {
      case 'CAMPAIGN':
        return { bg: '#581c87', border: '#a855f7', text: '#f3e8ff' }; // Purple
      case 'IP':
        return { bg: '#0369a1', border: '#38bdf8', text: '#e0f2fe' }; // Cyan/Blue
      case 'DOMAIN':
        return { bg: '#047857', border: '#34d399', text: '#ecfdf5' }; // Emerald
      case 'URL':
        return { bg: '#c2410c', border: '#fb923c', text: '#fff7ed' }; // Orange
      case 'HASH':
        return { bg: '#475569', border: '#94a3b8', text: '#f8fafc' }; // Slate
      case 'EMAIL':
        return { bg: '#d97706', border: '#fbbf24', text: '#fffbeb' }; // Amber
      case 'CVE':
        return { bg: '#881337', border: '#fb7185', text: '#ffe4e6' }; // Rose/Crimson
      default:
        return { bg: '#334155', border: '#64748b', text: '#ffffff' };
    }
  };

  const getNodeIcon = (type: GraphNodeType) => {
    switch (type) {
      case 'CAMPAIGN':
        return <ShieldAlert className="w-4 h-4" />;
      case 'IP':
        return <Network className="w-4 h-4" />;
      case 'DOMAIN':
        return <Globe className="w-4 h-4" />;
      case 'URL':
        return <LinkIcon className="w-4 h-4" />;
      case 'HASH':
        return <FileCode className="w-4 h-4" />;
      case 'EMAIL':
        return <Mail className="w-4 h-4" />;
      case 'CVE':
        return <ShieldAlert className="w-4 h-4" />;
    }
  };

  const toggleFilter = (type: GraphNodeType) => {
    setActiveFilters((prev) => ({ ...prev, [type]: !prev[type] }));
  };

  if (loading) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 flex flex-col items-center justify-center min-h-[420px]">
        <div className="animate-spin rounded-full h-9 w-9 border-b-2 border-emerald-500 mb-4" />
        <p className="text-slate-400 text-sm">Querying verified threat intelligence graph...</p>
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center min-h-[300px] flex flex-col items-center justify-center">
        <AlertTriangle className="w-10 h-10 text-amber-500 mb-3" />
        <h3 className="text-slate-200 font-medium mb-1">Relationship Graph Unavailable</h3>
        <p className="text-slate-400 text-sm max-w-md mb-4">{error || 'No graph data returned.'}</p>
      </div>
    );
  }

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
      {/* Header bar */}
      <div className="p-4 bg-slate-900/90 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-slate-100 font-semibold text-base flex items-center gap-2">
              <Network className="w-5 h-5 text-indigo-400" />
              IoC Relationship Graph
            </h3>
            <span className="px-2 py-0.5 rounded text-xs font-mono bg-slate-800 text-slate-300 border border-slate-700">
              {visibleNodes.length} Nodes &bull; {visibleEdges.length} Verified Edges
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Strictly derived from threat pulses, URL resolution, and SOC investigations.
          </p>
        </div>

        {/* Zoom & Reset Controls */}
        <div className="flex items-center gap-1.5 bg-slate-950/70 border border-slate-800 rounded-lg p-1">
          <button
            onClick={() => setZoom((z) => Math.min(2.5, z + 0.2))}
            title="Zoom In"
            className="p-1.5 rounded hover:bg-slate-800 text-slate-300 transition-colors"
          >
            <ZoomIn className="w-4 h-4" />
          </button>
          <button
            onClick={() => setZoom((z) => Math.max(0.4, z - 0.2))}
            title="Zoom Out"
            className="p-1.5 rounded hover:bg-slate-800 text-slate-300 transition-colors"
          >
            <ZoomOut className="w-4 h-4" />
          </button>
          <div className="w-px h-4 bg-slate-800 my-auto" />
          <button
            onClick={resetView}
            title="Reset Graph Position"
            className="p-1.5 rounded hover:bg-slate-800 text-slate-300 transition-colors"
          >
            <RotateCcw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Filter toolbar */}
      <div className="px-4 py-2 bg-slate-950/60 border-b border-slate-800 flex flex-wrap items-center gap-2 text-xs">
        <span className="text-slate-400 flex items-center gap-1 font-medium mr-1">
          <Filter className="w-3.5 h-3.5" /> Node Types:
        </span>
        {(['IP', 'DOMAIN', 'URL', 'HASH', 'EMAIL', 'CAMPAIGN'] as GraphNodeType[]).map((type) => {
          const active = activeFilters[type];
          const styling = getNodeColor(type, false);
          const count = data.nodes.filter((n) => n.node_type === type).length;
          return (
            <button
              key={type}
              onClick={() => toggleFilter(type)}
              className={`px-2.5 py-1 rounded-md flex items-center gap-1.5 transition-all border ${
                active
                  ? 'bg-slate-800 text-slate-200 border-slate-700 shadow-sm'
                  : 'bg-transparent text-slate-500 border-slate-800/80 hover:text-slate-400'
              }`}
            >
              <span
                className="w-2 h-2 rounded-full"
                style={{ backgroundColor: active ? styling.border : '#475569' }}
              />
              <span>{type}</span>
              <span className="font-mono text-[10px] text-slate-400">({count})</span>
            </button>
          );
        })}
      </div>

      {/* Main Canvas + Evidence Drawer */}
      <div className="grid grid-cols-1 lg:grid-cols-3 min-h-[480px]">
        {/* Graph Canvas */}
        <div
          className="lg:col-span-2 relative bg-slate-950 overflow-hidden cursor-grab active:cursor-grabbing select-none"
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onMouseLeave={handleMouseUp}
          onWheel={handleWheel}
        >
          {/* Subtle Grid pattern */}
          <div
            className="absolute inset-0 pointer-events-none opacity-20"
            style={{
              backgroundImage:
                'radial-gradient(circle at 1px 1px, #334155 1px, transparent 0)',
              backgroundSize: '24px 24px',
            }}
          />

          <svg
            ref={svgRef}
            viewBox={`0 0 ${width} ${height}`}
            className="w-full h-[480px]"
            style={{ touchAction: 'none' }}
          >
            <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
              <defs>
                {/* Arrow markers for edges */}
                <marker
                  id="arrow-default"
                  viewBox="0 0 10 10"
                  refX="26"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
                </marker>
                <marker
                  id="arrow-selected"
                  viewBox="0 0 10 10"
                  refX="26"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" fill="#38bdf8" />
                </marker>
              </defs>

              {/* Connecting Edges */}
              {visibleEdges.map((edge) => {
                const sPos = nodePositions[edge.source];
                const tPos = nodePositions[edge.target];
                if (!sPos || !tPos) return null;

                const isSelected = selectedEdge?.id === edge.id;

                return (
                  <g
                    key={edge.id}
                    className="cursor-pointer"
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedEdge(edge);
                    }}
                  >
                    <line
                      x1={sPos.x}
                      y1={sPos.y}
                      x2={tPos.x}
                      y2={tPos.y}
                      stroke={isSelected ? '#38bdf8' : '#334155'}
                      strokeWidth={isSelected ? 2.5 : 1.5}
                      strokeDasharray={edge.relationship.includes('INCIDENT') ? '4 3' : undefined}
                      markerEnd={isSelected ? 'url(#arrow-selected)' : 'url(#arrow-default)'}
                      className="transition-colors hover:stroke-indigo-400"
                    />
                    {/* Edge Label Pill at midpoint */}
                    <g transform={`translate(${(sPos.x + tPos.x) / 2}, ${(sPos.y + tPos.y) / 2})`}>
                      <rect
                        x="-45"
                        y="-9"
                        width="90"
                        height="18"
                        rx="4"
                        fill="#090d16"
                        stroke={isSelected ? '#38bdf8' : '#1e293b'}
                        strokeWidth="1"
                      />
                      <text
                        textAnchor="middle"
                        dominantBaseline="central"
                        fill={isSelected ? '#38bdf8' : '#94a3b8'}
                        fontSize="9"
                        fontFamily="monospace"
                        fontWeight="600"
                      >
                        {edge.relationship.replace(/_/g, ' ').slice(0, 14)}
                      </text>
                    </g>
                  </g>
                );
              })}

              {/* Nodes */}
              {visibleNodes.map((node) => {
                const pos = nodePositions[node.id];
                if (!pos) return null;

                const isSelected = selectedNode?.id === node.id;
                const colors = getNodeColor(node.node_type, node.is_center);
                const radius = node.is_center ? 30 : node.node_type === 'CAMPAIGN' ? 26 : 22;

                return (
                  <g
                    key={node.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    className="cursor-pointer group"
                    onClick={(e) => {
                      e.stopPropagation();
                      setSelectedNode(node);
                      // Clear selected edge when selecting a node
                      setSelectedEdge(null);
                    }}
                  >
                    {/* Outer Glow on selection or center */}
                    {(isSelected || node.is_center) && (
                      <circle
                        r={radius + 6}
                        fill="none"
                        stroke={node.is_center ? '#ef4444' : '#38bdf8'}
                        strokeWidth="2"
                        strokeDasharray={node.is_center ? '4 2' : undefined}
                        className="animate-pulse opacity-75"
                      />
                    )}

                    {/* Main Node Body */}
                    <circle
                      r={radius}
                      fill={colors.bg}
                      stroke={isSelected ? '#ffffff' : colors.border}
                      strokeWidth={isSelected ? 2.5 : 1.5}
                      className="transition-all duration-200 group-hover:brightness-125"
                    />

                    {/* Node Text / Icon */}
                    <text
                      textAnchor="middle"
                      dominantBaseline="central"
                      fill={colors.text}
                      fontSize={node.is_center ? '11' : '10'}
                      fontWeight="bold"
                      fontFamily="monospace"
                      pointerEvents="none"
                    >
                      {node.node_type === 'CAMPAIGN' ? 'CAMP' : node.node_type}
                    </text>

                    {/* Label beneath node */}
                    <g transform={`translate(0, ${radius + 14})`}>
                      <rect
                        x="-70"
                        y="-8"
                        width="140"
                        height="16"
                        rx="3"
                        fill="#030712"
                        opacity="0.85"
                        stroke="#1e293b"
                        strokeWidth="0.5"
                      />
                      <text
                        textAnchor="middle"
                        dominantBaseline="central"
                        fill="#cbd5e1"
                        fontSize="9.5"
                        fontWeight="500"
                        fontFamily="sans-serif"
                      >
                        {node.label.length > 20 ? `${node.label.slice(0, 18)}…` : node.label}
                      </text>
                    </g>
                  </g>
                );
              })}
            </g>
          </svg>

          {/* Canvas Floating Overlay helper */}
          <div className="absolute bottom-3 left-3 bg-slate-900/85 backdrop-blur border border-slate-800 rounded px-2.5 py-1 text-[11px] text-slate-400">
            Click any node or relationship line to view documented evidence
          </div>
        </div>

        {/* Evidence Inspector Side Panel */}
        <div className="bg-slate-900/95 border-t lg:border-t-0 lg:border-l border-slate-800 p-5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between pb-3 border-b border-slate-800 mb-4">
              <h4 className="text-slate-200 font-semibold text-sm flex items-center gap-2">
                <Info className="w-4 h-4 text-emerald-400" />
                Evidence Inspector
              </h4>
              <span className="text-[11px] px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 font-medium">
                Verified
              </span>
            </div>

            {selectedEdge ? (
              <div className="space-y-4">
                <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800">
                  <div className="text-xs text-slate-400 uppercase tracking-wider font-mono">
                    Relationship
                  </div>
                  <div className="text-slate-100 font-semibold text-sm mt-0.5">
                    {selectedEdge.relationship.replace(/_/g, ' ')}
                  </div>
                </div>

                <div className="space-y-2">
                  <label className="text-xs text-slate-400 font-medium">Evidence Documentation</label>
                  <p className="text-sm text-slate-200 bg-slate-950 p-3 rounded-lg border border-slate-800 leading-relaxed font-mono text-xs">
                    {selectedEdge.evidence}
                  </p>
                </div>

                <div className="flex items-center justify-between text-xs text-slate-400 pt-1">
                  <span>Source Feed / Context:</span>
                  <span className="text-slate-200 font-medium">{selectedEdge.source_feed}</span>
                </div>
              </div>
            ) : selectedNode ? (
              <div className="space-y-4">
                <div>
                  <div className="flex items-center gap-2 mb-1">
                    <span
                      className="p-1 rounded text-white"
                      style={{ backgroundColor: getNodeColor(selectedNode.node_type, selectedNode.is_center).bg }}
                    >
                      {getNodeIcon(selectedNode.node_type)}
                    </span>
                    <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                      {selectedNode.node_type}
                    </span>
                    {selectedNode.is_center && (
                      <span className="text-[10px] uppercase font-bold tracking-wider px-1.5 py-0.5 rounded bg-red-500/20 text-red-400 border border-red-500/30">
                        Investigated IoC
                      </span>
                    )}
                  </div>
                  <h5 className="text-slate-100 font-semibold text-sm break-all font-mono">
                    {selectedNode.label}
                  </h5>
                </div>

                {/* Severity & Risk Score badges */}
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <div className="bg-slate-950 p-2.5 rounded border border-slate-800">
                    <div className="text-slate-400 text-[10px] uppercase font-mono">Severity</div>
                    <div className="font-semibold text-slate-200 mt-0.5">
                      {selectedNode.severity || 'UNKNOWN'}
                    </div>
                  </div>
                  <div className="bg-slate-950 p-2.5 rounded border border-slate-800">
                    <div className="text-slate-400 text-[10px] uppercase font-mono">Risk Score</div>
                    <div className="font-semibold text-slate-200 mt-0.5">
                      {selectedNode.risk_score ?? '--'}/100
                    </div>
                  </div>
                </div>

                {/* Evidence Summary */}
                <div className="space-y-1.5">
                  <label className="text-xs text-slate-400 font-medium">Recorded Evidence</label>
                  <p className="text-xs text-slate-300 bg-slate-950 p-3 rounded-lg border border-slate-800 leading-relaxed">
                    {selectedNode.evidence_summary || 'No additional evidence recorded.'}
                  </p>
                </div>

                {/* Link to detail page if threat exists in DB and is not current */}
                {selectedNode.threat_id && selectedNode.threat_id !== threatId && (
                  <Link
                    to={`/threats/${selectedNode.threat_id}`}
                    className="inline-flex items-center gap-1.5 text-xs text-indigo-400 hover:text-indigo-300 font-medium pt-1 transition-colors"
                  >
                    Investigate indicator detail
                    <ExternalLink className="w-3.5 h-3.5" />
                  </Link>
                )}
              </div>
            ) : (
              <div className="text-center py-10 text-slate-500 text-xs">
                Select any node or edge to inspect verified threat intelligence records.
              </div>
            )}
          </div>

          {/* Strict Evidence Guarantee Footer */}
          <div className="pt-4 border-t border-slate-800 mt-4">
            <div className="flex items-start gap-2 bg-emerald-950/20 border border-emerald-800/40 rounded-lg p-2.5 text-[11px] text-emerald-300/90 leading-snug">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>
                Zero hypothetical links. All graph nodes and edges are strictly authenticated
                against monitored feed pulses and database records.
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

