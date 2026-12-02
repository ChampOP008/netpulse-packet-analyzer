import { useMemo, useState } from 'react';
import { AlertTriangle, Download, Network, Search, ShieldCheck, Upload } from 'lucide-react';
import { SAMPLE_PACKETS } from './utils/securityEngines';

export default function App() {
  const [packets, setPackets] = useState(SAMPLE_PACKETS);
  const [protocolFilter, setProtocolFilter] = useState('ALL');
  const [anomalyOnly, setAnomalyOnly] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedPacket, setSelectedPacket] = useState(SAMPLE_PACKETS[2]);

  const filteredPackets = useMemo(() => {
    return packets.filter((p) => {
      const matchesProto = protocolFilter === 'ALL' || p.protocol === protocolFilter;
      const matchesAnomaly = !anomalyOnly || Boolean(p.anomaly);
      const q = searchQuery.toLowerCase();
      const matchesQuery =
        !q ||
        p.src.toLowerCase().includes(q) ||
        p.dst.toLowerCase().includes(q) ||
        p.info.toLowerCase().includes(q) ||
        p.protocol.toLowerCase().includes(q);
      return matchesProto && matchesAnomaly && matchesQuery;
    });
  }, [packets, protocolFilter, anomalyOnly, searchQuery]);

  const protoBreakdown = useMemo(() => {
    const counts = {};
    for (const p of packets) counts[p.protocol] = (counts[p.protocol] || 0) + 1;
    return Object.entries(counts);
  }, [packets]);

  const anomalyCount = useMemo(() => packets.filter((p) => p.anomaly).length, [packets]);

  const handleCaptureUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      if (Array.isArray(parsed) && parsed.length > 0) {
        setPackets(parsed);
        setSelectedPacket(parsed[0]);
      }
    } catch {
      alert('Upload a valid JSON packet capture array.');
    }
  };

  const exportPackets = () => {
    const blob = new Blob([JSON.stringify({ total: packets.length, anomalies: anomalyCount, packets }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'netpulse-capture-report.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen bg-[#060a10] text-slate-100">
      <header className="sticky top-0 z-30 border-b border-white/10 bg-[#060a10]/90 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-400/15 text-sky-400 ring-1 ring-sky-400/30">
              <Network className="h-5 w-5" />
            </span>
            <div>
              <h1 className="font-display text-lg font-bold tracking-tight text-white">
                NetPulse WireScope
              </h1>
              <p className="font-mono text-[11px] text-sky-400">
                Network Packet Capture &amp; Anomaly Analyzer · by Abhay Naik
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl border border-white/15 bg-white/5 px-3 py-2 font-mono text-xs font-semibold text-slate-200 hover:border-sky-400">
              <Upload className="h-3.5 w-3.5" /> Load JSON Capture
              <input type="file" accept=".json" onChange={handleCaptureUpload} className="hidden" />
            </label>
            <button
              type="button"
              onClick={exportPackets}
              className="inline-flex items-center gap-1.5 rounded-xl border border-sky-400/30 bg-sky-400/10 px-3.5 py-2 font-mono text-xs font-semibold text-sky-300 hover:bg-sky-400/20"
            >
              <Download className="h-3.5 w-3.5" /> Export JSON
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
        {/* Top KPIs & Protocol Distribution */}
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="grid grid-cols-3 gap-3 lg:col-span-5">
            <Box label="Captured Frames" value={packets.length} color="text-white" />
            <Box label="Anomalies" value={anomalyCount} color="text-rose-400" />
            <Box label="Protocols" value={protoBreakdown.length} color="text-sky-400" />
          </div>

          <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-white/10 bg-[#0b111b] px-5 py-4 lg:col-span-7">
            <span className="font-mono text-[10px] font-bold text-slate-400 uppercase">
              Protocol Breakdown:
            </span>
            {protoBreakdown.map(([proto, count]) => (
              <span
                key={proto}
                className="rounded-lg border border-sky-400/20 bg-sky-400/10 px-2.5 py-1 font-mono text-xs text-sky-300"
              >
                {proto}: {count}
              </span>
            ))}
          </div>
        </div>

        {/* Filter Bar */}
        <div className="flex flex-col justify-between gap-3 rounded-2xl border border-white/10 bg-[#0b111b] p-4 sm:flex-row sm:items-center">
          <div className="relative flex-1">
            <Search className="absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search IP, port, protocol, or packet info..."
              className="w-full rounded-xl border border-white/10 bg-black/40 py-2.5 pr-4 pl-10 font-mono text-xs text-white placeholder:text-slate-500 outline-none focus:border-sky-400"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {['ALL', 'TLSv1.3', 'DNS', 'HTTP', 'SSH', 'TCP'].map((proto) => (
              <button
                key={proto}
                type="button"
                onClick={() => setProtocolFilter(proto)}
                className={`rounded-lg px-3 py-1.5 font-mono text-xs font-semibold ${
                  protocolFilter === proto
                    ? 'bg-sky-400 text-slate-950'
                    : 'bg-white/5 text-slate-300 hover:bg-white/10'
                }`}
              >
                {proto}
              </button>
            ))}
            <button
              type="button"
              onClick={() => setAnomalyOnly((a) => !a)}
              className={`rounded-lg border px-3 py-1.5 font-mono text-xs font-semibold ${
                anomalyOnly
                  ? 'border-rose-400 bg-rose-500/20 text-rose-200'
                  : 'border-white/10 bg-white/5 text-slate-300'
              }`}
            >
              Anomalies Only
            </button>
          </div>
        </div>

        {/* Packet Table + Frame Inspector */}
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="min-w-0 overflow-x-auto rounded-2xl border border-white/10 bg-[#0b111b] lg:col-span-8">
            <table className="w-full text-left font-mono text-xs">
              <thead className="border-b border-white/10 bg-black/40 text-[10px] text-slate-400 uppercase">
                <tr>
                  <th className="px-4 py-3">Time</th>
                  <th className="px-4 py-3">Source → Destination</th>
                  <th className="px-4 py-3">Proto</th>
                  <th className="px-4 py-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {filteredPackets.map((pkt) => (
                  <tr
                    key={pkt.id}
                    onClick={() => setSelectedPacket(pkt)}
                    className={`cursor-pointer transition ${
                      selectedPacket?.id === pkt.id ? 'bg-sky-400/10' : 'hover:bg-white/5'
                    }`}
                  >
                    <td className="px-4 py-3 text-slate-400">{pkt.time}</td>
                    <td className="px-4 py-3 text-white">
                      {pkt.src} <span className="text-sky-400">→</span> {pkt.dst}
                    </td>
                    <td className="px-4 py-3 text-sky-300">{pkt.protocol}</td>
                    <td className="px-4 py-3">
                      {pkt.anomaly ? (
                        <span className="inline-flex items-center gap-1 rounded bg-rose-500/20 px-2 py-0.5 text-[10px] text-rose-300">
                          <AlertTriangle className="h-3 w-3" /> ANOMALY
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-2 py-0.5 text-[10px] text-emerald-300">
                          <ShieldCheck className="h-3 w-3" /> CLEAN
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {selectedPacket && (
            <div className="min-w-0 space-y-3 rounded-2xl border border-white/10 bg-[#0b111b] p-5 lg:col-span-4">
              <p className="font-mono text-[10px] font-bold text-sky-400 uppercase">
                Frame #{selectedPacket.id} Deep Inspector
              </p>
              <p className="text-sm font-semibold text-white">{selectedPacket.info}</p>
              <div className="space-y-1 font-mono text-xs text-slate-300">
                <p>Protocol: {selectedPacket.protocol}</p>
                <p>Flags: {selectedPacket.flags}</p>
                <p>Length: {selectedPacket.length} bytes</p>
              </div>
              {selectedPacket.anomaly && (
                <div className="rounded-xl border border-rose-500/30 bg-rose-500/15 p-3 text-xs text-rose-200">
                  {selectedPacket.anomaly}
                </div>
              )}
              <div>
                <p className="mb-1 font-mono text-[10px] text-slate-400 uppercase">Hex Payload</p>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-xl bg-black/50 p-3 font-mono text-[11px] text-sky-300">
                  {selectedPacket.hex}
                </pre>
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}

function Box({ label, value, color }) {
  return (
    <div className="rounded-2xl border border-white/10 bg-[#0b111b] p-4">
      <p className="font-mono text-[10px] text-slate-400 uppercase">{label}</p>
      <p className={`mt-1 font-display text-2xl font-bold ${color}`}>{value}</p>
    </div>
  );
}
