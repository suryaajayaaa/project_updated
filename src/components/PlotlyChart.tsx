import { useEffect, useRef } from 'react';
import Plotly from 'plotly.js-dist-min';

interface PlotlyChartProps {
  data: Record<string, unknown>[];
  layout: Record<string, unknown>;
  config?: Record<string, unknown>;
  className?: string;
  onPointClick?: (event: unknown) => void;
}

export function PlotlyChart({ data, layout, config, className = 'w-full h-72', onPointClick }: PlotlyChartProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const mergedConfig = {
      responsive: true,
      displaylogo: false,
      modeBarButtonsToRemove: ['lasso2d', 'select2d', 'autoScale2d'],
      ...config,
    };

    const mergedLayout = {
      autosize: true,
      margin: { t: 28, r: 20, b: 36, l: 42 },
      paper_bgcolor: 'rgba(0,0,0,0)',
      plot_bgcolor: 'rgba(0,0,0,0)',
      font: { family: 'DM Sans, system-ui, sans-serif', size: 12 },
      ...layout,
    };

    Plotly.react(el, data as Plotly.Data[], mergedLayout as Partial<Plotly.Layout>, mergedConfig as Partial<Plotly.Config>);

    if (onPointClick) {
      const plotlyEl = el as HTMLDivElement & {
        on?: (evt: string, cb: (e: unknown) => void) => void;
        removeAllListeners?: (evt: string) => void;
      };
      plotlyEl.removeAllListeners?.('plotly_click');
      plotlyEl.on?.('plotly_click', onPointClick);
    }

    const resizeObserver = new ResizeObserver(() => {
      if (containerRef.current) {
        Plotly.Plots.resize(containerRef.current);
      }
    });
    resizeObserver.observe(el);

    return () => {
      resizeObserver.disconnect();
    };
  }, [data, layout, config, onPointClick]);

  useEffect(() => {
    return () => {
      if (containerRef.current) {
        Plotly.purge(containerRef.current);
      }
    };
  }, []);

  return <div ref={containerRef} className={className} />;
}
