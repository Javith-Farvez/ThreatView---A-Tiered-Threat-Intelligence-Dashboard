import React, { useState } from 'react';
import { MapContainer, TileLayer, CircleMarker, Popup } from 'react-leaflet';
import { Globe } from 'lucide-react';
import { CountryThreatCount } from '../types';

interface GlobalThreatMapProps {
  countries: CountryThreatCount[];
  loading: boolean;
}

// Known coordinates for country codes
const COUNTRY_COORDS: Record<string, { lat: number; lng: number; name: string }> = {
  US: { lat: 37.0902, lng: -95.7129, name: 'United States' },
  GB: { lat: 55.3781, lng: -3.4360, name: 'United Kingdom' },
  DE: { lat: 51.1657, lng: 10.4515, name: 'Germany' },
  NL: { lat: 52.1326, lng: 5.2913, name: 'Netherlands' },
  RU: { lat: 61.5240, lng: 105.3188, name: 'Russia' },
  CN: { lat: 35.8617, lng: 104.1954, name: 'China' },
  BR: { lat: -14.2350, lng: -51.9253, name: 'Brazil' },
  IN: { lat: 20.5937, lng: 78.9629, name: 'India' },
  JP: { lat: 36.2048, lng: 138.2529, name: 'Japan' },
  AU: { lat: -25.2744, lng: 133.7751, name: 'Australia' },
  AR: { lat: -38.4161, lng: -63.6167, name: 'Argentina' },
  FR: { lat: 46.2276, lng: 2.2137, name: 'France' },
  CA: { lat: 56.1304, lng: -106.3468, name: 'Canada' },
  ZA: { lat: -30.5595, lng: 22.9375, name: 'South Africa' },
  KR: { lat: 35.9078, lng: 127.7669, name: 'South Korea' },
  ES: { lat: 40.4637, lng: -3.7492, name: 'Spain' },
  IT: { lat: 41.8719, lng: 12.5674, name: 'Italy' },
  PL: { lat: 51.9194, lng: 19.1451, name: 'Poland' },
  UA: { lat: 48.3794, lng: 31.1656, name: 'Ukraine' },
  MX: { lat: 23.6345, lng: -102.5528, name: 'Mexico' },
  TR: { lat: 38.9637, lng: 35.2433, name: 'Turkey' },
  SG: { lat: 1.3521, lng: 103.8198, name: 'Singapore' },
};

export const GlobalThreatMap: React.FC<GlobalThreatMapProps> = ({ countries, loading }) => {
  const [activeCountry, setActiveCountry] = useState<CountryThreatCount | null>(null);

  // Default world center
  const centerPosition: [number, number] = [20, 0];
  const safeCountries = Array.isArray(countries) ? countries : [];

  return (
    <div className="p-5 rounded-2xl bg-slate-900/90 border border-slate-800 shadow-xl flex flex-col justify-between">
      
      {/* Card Header */}
      <div className="flex items-center justify-between mb-4">
        <div>
          <h3 className="text-base font-bold text-white flex items-center gap-2">
            <Globe className="w-4 h-4 text-cyan-400" />
            Global Threat Map
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Geographic density of threat indicators detected by SOC sensor grid
          </p>
        </div>
        <span className="px-2.5 py-1 rounded-md text-[10px] font-mono font-bold bg-cyan-950/80 text-cyan-400 border border-cyan-800">
          REACT LEAFLET
        </span>
      </div>

      {/* Leaflet Map Container */}
      <div className="w-full h-80 rounded-xl overflow-hidden border border-slate-800 relative bg-[#080d1a]">
        {loading ? (
          <div className="w-full h-full flex items-center justify-center text-xs font-mono text-cyan-400 animate-pulse">
            Loading interactive threat map...
          </div>
        ) : safeCountries.length === 0 ? (
          <div className="w-full h-full flex flex-col items-center justify-center text-center px-6">
            <Globe className="w-8 h-8 text-slate-600 mb-2" />
            <p className="text-xs font-semibold text-slate-300">No Country Attribution Recorded</p>
            <p className="text-[11px] font-mono text-slate-500 mt-1 max-w-sm">
              Geographic indicators will render here when active feeds supply country metadata.
            </p>
          </div>
        ) : (
          <MapContainer
            center={centerPosition}
            zoom={2}
            scrollWheelZoom={false}
            className="w-full h-full"
            style={{ background: '#080d1a' }}
          >
            {/* Dark CartoDB Tiles */}
            <TileLayer
              attribution='&copy; <a href="https://carto.com/">CARTO</a>'
              url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
            />

            {safeCountries.map((c, idx) => {
              const code = (c.country_code || '').toUpperCase();
              if (!code || !COUNTRY_COORDS[code]) return null;
              const coords = COUNTRY_COORDS[code];
              
              // Calculate radius proportional to count
              const radius = Math.min(Math.max((c.count || 1) * 4, 8), 22);

              return (
                <CircleMarker
                  key={`${code}-${idx}`}
                  center={[coords.lat, coords.lng]}
                  radius={radius}
                  pathOptions={{
                    color: '#06b6d4',
                    fillColor: '#ef4444',
                    fillOpacity: 0.6,
                    weight: 2,
                  }}
                  eventHandlers={{
                    click: () => setActiveCountry(c),
                  }}
                >
                  <Popup>
                    <div className="p-1 max-w-xs text-xs font-sans">
                      <div className="flex items-center justify-between font-bold border-b border-slate-700 pb-1.5 mb-1.5">
                        <span className="text-white flex items-center gap-1.5">
                          <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-cyan-950 text-cyan-300 border border-cyan-800">
                            {c.country_code}
                          </span>
                          {c.country_name}
                        </span>
                      </div>
                      
                      <div className="space-y-1 font-mono text-[11px]">
                        <div className="flex justify-between gap-4">
                          <span className="text-slate-400">Total Indicators:</span>
                          <span className="text-white font-bold">{c.count}</span>
                        </div>
                        <div className="flex justify-between gap-4">
                          <span className="text-slate-400">Critical Threats:</span>
                          <span className="text-red-400 font-bold">{c.critical_count ?? 0}</span>
                        </div>
                        {c.top_threat_type && (
                          <div className="flex justify-between gap-4">
                            <span className="text-slate-400">Top Category:</span>
                            <span className="text-cyan-300 font-bold">{c.top_threat_type}</span>
                          </div>
                        )}
                      </div>
                    </div>
                  </Popup>
                </CircleMarker>
              );
            })}
          </MapContainer>
        )}
      </div>

      {/* Selected Country Details Card */}
      {activeCountry && (
        <div className="mt-4 p-3 rounded-xl bg-slate-950 border border-cyan-500/30 flex items-center justify-between text-xs font-mono">
          <div className="flex items-center gap-3">
            <span className="px-2 py-0.5 rounded font-bold bg-cyan-950 text-cyan-400 border border-cyan-800 uppercase">
              {activeCountry.country_code}
            </span>
            <div>
              <span className="text-white font-bold block">{activeCountry.country_name}</span>
              <span className="text-slate-400 text-[10px]">
                {activeCountry.count} Total Threats ({activeCountry.percentage}% of global volume)
              </span>
            </div>
          </div>
          <button
            onClick={() => setActiveCountry(null)}
            className="text-slate-400 hover:text-white text-[10px] font-bold underline"
          >
            Clear Selection
          </button>
        </div>
      )}

    </div>
  );
};
