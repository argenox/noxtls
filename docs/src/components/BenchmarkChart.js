import React, { useMemo, useState } from 'react';
import useBaseUrl from '@docusaurus/useBaseUrl';
import styles from './BenchmarkChart.module.css';

const DEFAULT_COLORS = {
  'NoxTLS-HW': '#00aaff',
  'NoxTLS-HW (BA418 Keccak)': '#00aaff',
  'NoxTLS': '#00aaff',
  'NoxTLS-SW': '#0ea5a4',
  'Vendor HW SDK': '#f59e0b',
  'Vendor SW ASM': '#8b5cf6',
  'Library A (HW ALT)': '#f97316',
  'Library A (SW)': '#64748b',
  'Library B (SW ASM)': '#a855f7',
  'Library B (SW)': '#a855f7',
  'Library B': '#a855f7',
  Flash: '#00aaff',
  'Static RAM': '#0ea5a4',
};

function formatNumber(value, unit, decimals) {
  if (value == null || Number.isNaN(value)) return 'N/A';
  if (typeof decimals === 'number') {
    const formatted = value.toLocaleString('en-US', {
      minimumFractionDigits: decimals,
      maximumFractionDigits: decimals,
    });
    return unit ? `${formatted} ${unit}` : formatted;
  }
  if (value >= 1000) {
    const formatted = Math.round(value).toLocaleString('en-US');
    return unit ? `${formatted} ${unit}` : formatted;
  }
  if (value >= 100) {
    const formatted = value.toLocaleString('en-US', { maximumFractionDigits: 1 });
    return unit ? `${formatted} ${unit}` : formatted;
  }
  const formatted = value.toLocaleString('en-US', { maximumFractionDigits: 2 });
  return unit ? `${formatted} ${unit}` : formatted;
}

function getSeriesMarker(seriesItem, allSeries) {
  const label = seriesItem.label || '';
  const hasMultipleNox = allSeries.filter((s) => (s.label || '').startsWith('NoxTLS')).length > 1;
  const hasMultipleLibA = allSeries.filter((s) => (s.label || '').startsWith('Library A')).length > 1;
  const hasMultipleVendor = allSeries.filter((s) => (s.label || '').startsWith('Vendor ')).length > 1;

  if (label.startsWith('NoxTLS')) {
    const tag = hasMultipleNox ? (label.includes('HW') ? 'HW' : label.includes('SW') ? 'SW' : '') : '';
    return { kind: 'logo', tag };
  }
  if (label.startsWith('Library A')) {
    const tag = hasMultipleLibA ? (label.includes('HW') ? 'HW' : 'SW') : '';
    return { kind: 'letter', letter: 'A', tag };
  }
  if (label.startsWith('Library B')) {
    return { kind: 'letter', letter: 'B', tag: '' };
  }
  if (label.startsWith('Vendor ')) {
    const tag = hasMultipleVendor ? (label.includes('HW') ? 'HW' : 'SW') : 'HW';
    return { kind: 'letter', letter: 'V', tag };
  }
  if (label.startsWith('nRF52840')) return { kind: 'chip', text: '52840' };
  if (label.startsWith('nRF54L15')) return { kind: 'chip', text: '54L15' };
  if (label.startsWith('ESP32-S31')) return { kind: 'chip', text: 'S31' };
  if (label.startsWith('STM32F439')) return { kind: 'chip', text: 'F439' };
  if (label.startsWith('STM32U575')) return { kind: 'chip', text: 'U575' };
  return null;
}

function SeriesMarker({ marker, color, logoUrl }) {
  if (!marker) return null;

  if (marker.kind === 'logo') {
    return (
      <span className={styles.markerWrap}>
        <img
          src={logoUrl}
          alt="NoxTLS"
          className={styles.markerLogo}
          width={22}
          height={13}
        />
        {marker.tag && (
          <span
            className={styles.markerSubTag}
            style={{ color, borderColor: color }}
          >
            {marker.tag}
          </span>
        )}
      </span>
    );
  }

  if (marker.kind === 'letter') {
    return (
      <span className={styles.markerWrap}>
        <span
          className={styles.markerLetter}
          style={{ backgroundColor: color }}
        >
          {marker.letter}
        </span>
        {marker.tag && (
          <span
            className={styles.markerSubTag}
            style={{ color, borderColor: color }}
          >
            {marker.tag}
          </span>
        )}
      </span>
    );
  }

  if (marker.kind === 'chip') {
    return (
      <span className={styles.markerWrap}>
        <span
          className={styles.markerChip}
          style={{ color, borderColor: color }}
        >
          {marker.text}
        </span>
      </span>
    );
  }

  return null;
}

export default function BenchmarkChart({
  title,
  subtitle,
  unit = '',
  higherIsBetter = true,
  defaultScale = 'row',
  allowLogToggle = true,
  showBarLabels = false,
  decimals,
  series = [],
  data = [],
  note,
}) {
  const logoUrl = useBaseUrl('/img/noxtls-logo-25.webp');
  const [hidden, setHidden] = useState(() => new Set());

  const activeSeries = useMemo(
    () => series.filter((s) => !hidden.has(s.key)),
    [series, hidden]
  );

  const markersByKey = useMemo(() => {
    const map = {};
    for (const s of series) {
      map[s.key] = showBarLabels ? null : getSeriesMarker(s, series);
    }
    return map;
  }, [series, showBarLabels]);

  const hasInlineMarkers = useMemo(
    () => !showBarLabels && series.some((s) => markersByKey[s.key] != null),
    [series, showBarLabels, markersByKey]
  );

  const { maxVal, minPosVal } = useMemo(() => {
    let maxV = 0;
    let minV = Infinity;
    for (const row of data) {
      for (const s of activeSeries) {
        const v = row[s.key];
        if (typeof v === 'number' && v > 0) {
          if (v > maxV) maxV = v;
          if (v < minV) minV = v;
        }
      }
    }
    return {
      maxVal: maxV,
      minPosVal: minV < Infinity ? minV : 1,
    };
  }, [data, activeSeries]);

  const initialScale = defaultScale === 'auto' ? 'row' : defaultScale;
  const [scaleOverride, setScaleOverride] = useState(null);
  const scale = scaleOverride || initialScale;

  const toggleSeries = (key) => {
    setHidden((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else if (series.length - next.size > 1) {
        next.add(key);
      }
      return next;
    });
  };

  const barPercent = (val, rowMax) => {
    if (typeof val !== 'number' || val <= 0) return 0;
    if (scale === 'row') {
      const denom = rowMax > 0 ? rowMax * 1.06 : 1;
      return Math.max(1.5, Math.min(100, (val / denom) * 100));
    }
    if (scale === 'log') {
      if (maxVal <= 0) return 0;
      const lo = Math.max(minPosVal * 0.45, 1e-6);
      const hi = maxVal;
      if (hi <= lo) return 100;
      const pct = ((Math.log10(val) - Math.log10(lo)) / (Math.log10(hi) - Math.log10(lo))) * 100;
      return Math.max(3, Math.min(100, pct));
    }
    if (maxVal <= 0) return 0;
    const denom = maxVal * 1.04;
    return Math.max(1.5, Math.min(100, (val / denom) * 100));
  };

  const isBestInRow = (row, val) => {
    if (typeof val !== 'number' || val <= 0) return false;
    const vals = activeSeries
      .map((s) => row[s.key])
      .filter((v) => typeof v === 'number' && v > 0);
    if (vals.length <= 1) return false;
    const target = higherIsBetter ? Math.max(...vals) : Math.min(...vals);
    return Math.abs(val - target) <= target * 0.005;
  };

  return (
    <div className={styles.card}>
      <div className={styles.header}>
        <div className={styles.titleBlock}>
          {title && <h4 className={styles.title}>{title}</h4>}
          {subtitle && <p className={styles.subtitle}>{subtitle}</p>}
        </div>
        <div className={styles.controls}>
          <span
            className={`${styles.badge} ${
              higherIsBetter ? styles.badgeHigher : styles.badgeLower
            }`}
          >
            {higherIsBetter ? 'Higher is better ↑' : 'Lower is better ↓'}
          </span>
          {allowLogToggle && (
            <div className={styles.scaleToggle} role="group" aria-label="Chart scale">
              <button
                type="button"
                title="Linear scale fitted to each operation row"
                className={`${styles.scaleBtn} ${scale === 'row' ? styles.scaleBtnActive : ''}`}
                onClick={() => setScaleOverride('row')}
              >
                Per-row
              </button>
              <button
                type="button"
                title="Single shared linear scale across all rows"
                className={`${styles.scaleBtn} ${scale === 'linear' ? styles.scaleBtnActive : ''}`}
                onClick={() => setScaleOverride('linear')}
              >
                Shared
              </button>
              <button
                type="button"
                title="Logarithmic scale across all rows"
                className={`${styles.scaleBtn} ${scale === 'log' ? styles.scaleBtnActive : ''}`}
                onClick={() => setScaleOverride('log')}
              >
                Log
              </button>
            </div>
          )}
        </div>
      </div>

      <div className={styles.legend}>
        {series.map((s) => {
          const color = s.color || DEFAULT_COLORS[s.label] || '#00aaff';
          const isHidden = hidden.has(s.key);
          const marker = markersByKey[s.key];
          return (
            <button
              key={s.key}
              type="button"
              onClick={() => toggleSeries(s.key)}
              className={`${styles.legendItem} ${isHidden ? styles.legendItemHidden : ''}`}
              title={`Click to ${isHidden ? 'show' : 'hide'} ${s.label}`}
            >
              {marker?.kind === 'logo' ? (
                <img
                  src={logoUrl}
                  alt=""
                  className={styles.legendLogo}
                  width={18}
                  height={11}
                />
              ) : marker?.kind === 'letter' ? (
                <span
                  className={styles.legendLetter}
                  style={{ backgroundColor: color }}
                >
                  {marker.letter}
                </span>
              ) : (
                <span className={styles.swatch} style={{ backgroundColor: color }} />
              )}
              <span>{s.label}</span>
            </button>
          );
        })}
      </div>

      <div className={styles.rows}>
        {data.map((row) => {
          const rowVals = activeSeries
            .map((s) => row[s.key])
            .filter((v) => typeof v === 'number' && v > 0);
          const rowMax = rowVals.length > 0 ? Math.max(...rowVals) : 0;

          return (
            <div key={row.name} className={styles.row}>
              <div className={styles.rowLabel}>
                <span className={styles.opName}>{row.name}</span>
                {row.sublabel && <span className={styles.opSublabel}>{row.sublabel}</span>}
              </div>
              <div className={styles.barsCol}>
                {activeSeries.map((s) => {
                  const val = row[s.key];
                  const color = s.color || DEFAULT_COLORS[s.label] || '#00aaff';
                  const missing = typeof val !== 'number' || val <= 0;
                  const pct = barPercent(val, rowMax);
                  const best = isBestInRow(row, val);
                  const isNox = s.label.startsWith('NoxTLS');
                  const marker = markersByKey[s.key];

                  return (
                    <div
                      key={s.key}
                      className={`${styles.barRow} ${
                        showBarLabels
                          ? styles.barRowLabeled
                          : hasInlineMarkers
                            ? styles.barRowTip
                            : ''
                      }`}
                      title={`${row.name} — ${s.label}: ${
                        missing ? 'Not supported' : formatNumber(val, unit, decimals)
                      }`}
                    >
                      {showBarLabels ? (
                        <>
                          <span className={styles.barSeriesLabel}>
                            <span
                              className={styles.barSeriesDot}
                              style={{ backgroundColor: color }}
                            />
                            {s.shortLabel || s.label}
                          </span>
                          <div className={styles.barTrack}>
                            {!missing && (
                              <div
                                className={`${styles.barFill} ${isNox ? styles.barFillNox : ''}`}
                                style={{
                                  width: `${pct}%`,
                                  backgroundColor: color,
                                }}
                              />
                            )}
                          </div>
                          <span
                            className={`${styles.barValue} ${
                              best ? styles.barValueBest : ''
                            } ${missing ? styles.barValueMissing : ''}`}
                          >
                            {missing ? 'N/A' : formatNumber(val, unit, decimals)}
                          </span>
                        </>
                      ) : hasInlineMarkers ? (
                        <div className={styles.tipTrack}>
                          {!missing && (
                            <div
                              className={`${styles.tipBarFill} ${isNox ? styles.barFillNox : ''}`}
                              style={{
                                '--pct': (pct / 100).toFixed(4),
                                backgroundColor: color,
                              }}
                            />
                          )}
                          <span className={styles.tipEnd}>
                            <SeriesMarker marker={marker} color={color} logoUrl={logoUrl} />
                            <span
                              className={`${styles.tipValue} ${
                                best ? styles.barValueBest : ''
                              } ${missing ? styles.barValueMissing : ''}`}
                            >
                              {missing ? 'N/A' : formatNumber(val, unit, decimals)}
                            </span>
                          </span>
                        </div>
                      ) : (
                        <>
                          <div className={styles.barTrack}>
                            {!missing && (
                              <div
                                className={`${styles.barFill} ${isNox ? styles.barFillNox : ''}`}
                                style={{
                                  width: `${pct}%`,
                                  backgroundColor: color,
                                }}
                              />
                            )}
                          </div>
                          <span
                            className={`${styles.barValue} ${
                              best ? styles.barValueBest : ''
                            } ${missing ? styles.barValueMissing : ''}`}
                          >
                            {missing ? 'N/A' : formatNumber(val, unit, decimals)}
                          </span>
                        </>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      {(note || scale === 'row') && (
        <p className={styles.note}>
          {scale === 'row' && (
            <>Each row uses its own linear scale (0 to ~106% of that operation&apos;s longest bar) for direct proportional comparison. </>
          )}
          {note}
        </p>
      )}
    </div>
  );
}
