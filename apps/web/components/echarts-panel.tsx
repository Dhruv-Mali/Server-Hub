'use client';
import * as echarts from 'echarts';
import { useEffect, useRef, useState } from 'react';

export type EChartsOption = echarts.EChartsOption;

function readDocumentTheme(): 'light' | 'dark' {
  if (typeof document === 'undefined') return 'light';
  return document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light';
}

export function useThemeMode(): 'light' | 'dark' {
  const [theme, setTheme] = useState<'light' | 'dark'>(() => readDocumentTheme());

  useEffect(() => {
    setTheme(readDocumentTheme());
    const observer = new globalThis.MutationObserver(() => {
      setTheme(readDocumentTheme());
    });
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ['data-theme'],
    });
    return () => observer.disconnect();
  }, []);

  return theme;
}

export function EChartsPanel({
  title,
  subtitle,
  buildOption,
  height = 240,
}: {
  title: string;
  subtitle?: string;
  buildOption: (theme: 'light' | 'dark') => EChartsOption;
  height?: number;
}) {
  const theme = useThemeMode();
  const containerRef = useRef<globalThis.HTMLDivElement | null>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);
  const buildOptionRef = useRef(buildOption);
  buildOptionRef.current = buildOption;

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    chartRef.current?.dispose();
    const chart = echarts.init(el, theme === 'dark' ? 'dark' : undefined, {
      renderer: 'canvas',
    });
    chartRef.current = chart;
    chart.setOption(buildOptionRef.current(theme), { notMerge: true });

    const resizeObserver = new globalThis.ResizeObserver(() => {
      chart.resize();
    });
    resizeObserver.observe(el);

    return () => {
      resizeObserver.disconnect();
      chart.dispose();
      chartRef.current = null;
    };
  }, [theme]);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    chart.setOption(buildOption(theme), { notMerge: false, lazyUpdate: true });
  }, [buildOption, theme]);

  return (
    <div className="chart-card">
      <div className="chart-header">
        <strong>{title}</strong>
        {subtitle && <small>{subtitle}</small>}
      </div>
      <div ref={containerRef} style={{ width: '100%', height }} />
    </div>
  );
}
