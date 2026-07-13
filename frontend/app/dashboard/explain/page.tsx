'use client';

import { Suspense, useEffect, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { api } from '@/lib/api';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip as RechartsTooltip,
  ResponsiveContainer,
  Cell
} from 'recharts';

type ExplainResult = {
  feature_values: Record<string, number>;
  feature_importance: Record<string, number>;
  top_contributors: { feature: string; value: number; importance: number; impact: number }[];
  top_shap_features?: { feature: string; shap_value: number }[];
  groups?: Record<string, { feature: string; value: number; importance: number; impact: number }[]>;
  reasoning?: string[];
  prediction: { attack_type: string; severity: string; confidence: number; confidence_text?: string; uncertainty: number; summary: string };
};

function ExplainPageInner() {
  const searchParams = useSearchParams();
  const alertId = searchParams.get('id');
  const [explain, setExplain] = useState<ExplainResult | null>(null);
  const [globalImp, setGlobalImp] = useState<Record<string, number> | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (alertId) {
      setLoading(true);
      setError('');
      api<ExplainResult>(`/api/explain/alert/${alertId}`, { method: 'POST' })
        .then(setExplain)
        .catch((e) => setError(e.message))
        .finally(() => setLoading(false));
    }
  }, [alertId]);

  useEffect(() => {
    api<Record<string, number>>('/api/explain/global')
      .then(setGlobalImp)
      .catch(() => setGlobalImp(null));
  }, []);

  return (
    <div className="max-w-7xl mx-auto p-4 space-y-6">
      <h2 className="text-xl font-bold text-soc-green font-mono">EXPLAINABILITY</h2>

      {alertId && (
        <div className="border border-soc-border rounded-lg bg-soc-panel p-4">
          <h3 className="text-soc-blue mb-2">Alert #{alertId} — Explanation</h3>
          {loading && <p className="text-gray-400">Loading...</p>}
          {error && <p className="text-soc-red">{error}</p>}
          {explain && (
            <div className="space-y-6">
              
              {/* PREDICTION CORE */}
              <div className="p-4 bg-soc-bg rounded-lg border border-soc-border/50">
                <p className="text-sm text-gray-400 mb-2 font-mono">INCIDENT SUMMARY</p>
                <p className="font-mono text-lg text-white mb-3">{explain.prediction.summary}</p>
                
                <div className="flex flex-wrap gap-4 text-sm mt-1">
                  <div className="flex flex-col">
                    <span className="text-gray-500 text-xs">ATTACK</span>
                    <span className="text-soc-red font-mono font-bold uppercase">{explain.prediction.attack_type}</span>
                  </div>
                  <div className="flex flex-col">
                    <span className="text-gray-500 text-xs">SEVERITY</span>
                    <span className="text-soc-amber font-mono font-bold uppercase">{explain.prediction.severity}</span>
                  </div>
                  <div className="flex flex-col">
                    <span className="text-gray-500 text-xs">CONFIDENCE</span>
                    <div className="flex flex-col gap-1 mt-1">
                      <span className="text-soc-green font-mono text-xl leading-none">
                        {Number.isFinite(explain.prediction.confidence) ? (explain.prediction.confidence * 100).toFixed(0) : 0}%
                      </span>
                      <span className="text-xs text-gray-400">
                        {explain.prediction.confidence > 0.85
                          ? "High confidence detection"
                          : explain.prediction.confidence > 0.6
                          ? "Moderate confidence - needs review"
                          : "Low confidence - fallback triggered"}
                      </span>
                    </div>
                  </div>
                  <div className="flex flex-col border-l border-soc-border pl-4 ml-2">
                    <span className="text-soc-amber text-xs font-bold tracking-widest uppercase mb-1">RISK SCORE</span>
                    <span className="text-3xl font-mono text-white leading-none">
                      {Math.min(100, Math.round(explain.prediction.confidence * 100 * (explain.prediction.severity === 'high' || explain.prediction.severity === 'critical' ? 1.2 : 1)))}/100
                    </span>
                  </div>
                </div>
              </div>

              {/* HUMAN REASONING LOGIC */}
              {explain.reasoning && explain.reasoning.length > 0 && (
                <div>
                  <p className="text-sm text-gray-400 mb-2">Automated SOC Reasoning</p>
                  <ul className="list-disc list-inside space-y-1 bg-soc-bg p-3 rounded border border-soc-border/50">
                    {explain.reasoning.map((r, idx) => (
                      <li key={idx} className="text-sm text-gray-200 font-mono">{r}</li>
                    ))}
                  </ul>
                </div>
              )}

              {explain.top_shap_features && explain.top_shap_features.length > 0 && (
                <div>
                  <p className="text-sm text-gray-400 mb-2">Top SHAP Features (Per Prediction)</p>
                  <div className="bg-soc-bg p-3 rounded border border-soc-border/50 space-y-1">
                    {explain.top_shap_features.map((item, idx) => (
                      <div key={`${item.feature}-${idx}`} className="flex justify-between text-xs font-mono">
                        <span className="text-gray-300">{item.feature}</span>
                        <span className="text-soc-green">{item.shap_value.toFixed(6)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* TOP LOCAL CONTRIBUTORS BAR CHART */}
              <div>
                <p className="text-sm text-gray-400 mb-2">Factors Increasing / Decreasing Attack Probability</p>
                <div className="h-64 mt-2">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={explain.top_contributors.slice(0, 10).map((c) => ({
                        name: c.feature,
                        impact: Number.isFinite(c.impact) ? c.impact : 0,
                        value: Number.isFinite(c.value) ? c.value : 0,
                        label: c.impact > 0 ? "Increase Risk" : "Reduce Risk"
                      }))}
                      layout="vertical"
                      margin={{ top: 5, right: 30, left: 100, bottom: 5 }}
                    >
                      <XAxis type="number" stroke="#8b949e" />
                      <YAxis type="category" dataKey="name" stroke="#8b949e" width={90} tick={{ fontSize: 12 }} />
                      <RechartsTooltip
                        contentStyle={{ background: '#161b22', border: '1px solid #30363d', borderRadius: '6px' }}
                        formatter={(val: number, name: string, props: any) => [
                          `${props.payload.label} (${val.toFixed(4)})`,
                          'Impact'
                        ]}
                      />
                      <Bar dataKey="impact" radius={[0, 4, 4, 0]}>
                        {
                          explain.top_contributors.slice(0, 10).map((entry, index) => (
                            <Cell key={`cell-${index}`} fill={(entry.impact || 0) > 0 ? '#3fb950' : '#da3633'} />
                          ))
                        }
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              {/* CONTEXTUAL FEATURE GROUPS */}
              {explain.groups && (
                <div>
                   <p className="text-sm text-gray-400 mb-2">Attack Behavior Analysis</p>
                   <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                     {Object.entries(explain.groups).map(([groupName, features]) => {
                       if (!features || features.length === 0) return null;
                       return (
                         <div key={groupName} className="p-3 bg-soc-bg border border-soc-border/50 rounded flex flex-col">
                           <h4 className="text-xs uppercase text-soc-blue font-bold tracking-wider mb-2 border-b border-soc-border pb-1">
                             {groupName}
                           </h4>
                           <ul className="space-y-1">
                             {features.map((f: any, i: number) => (
                               <li key={i} className="flex justify-between text-xs font-mono">
                                 <span className="text-gray-400 truncate pr-2 max-w-[60%]" title={f.feature}>{f.feature}</span>
                                 <span className={f.impact > 0 ? "text-soc-green" : "text-soc-red"}>
                                   {f.value.toFixed(2)}
                                 </span>
                               </li>
                             ))}
                           </ul>
                         </div>
                       );
                     })}
                   </div>
                </div>
              )}
              
            </div>
          )}
        </div>
      )}

      {globalImp && (
        <div className="border border-soc-border rounded-lg bg-soc-panel p-4">
          <h3 className="text-soc-blue mb-4">Global feature importance</h3>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={Object.entries(globalImp)
                  .sort((a, b) => b[1] - a[1])
                  .slice(0, 15)
                  .map(([name, val]) => ({ name, value: val * 100 }))}
                layout="vertical"
                margin={{ top: 5, right: 30, left: 100, bottom: 5 }}
              >
                <XAxis type="number" stroke="#8b949e" tickFormatter={(v) => `${v}%`} />
                <YAxis type="category" dataKey="name" stroke="#8b949e" width={90} tick={{ fontSize: 12 }} />
                <RechartsTooltip
                  contentStyle={{ background: '#161b22', border: '1px solid #30363d', borderRadius: '6px' }}
                  formatter={(val: number) => [`${val.toFixed(2)}%`, 'Importance']}
                />
                <Bar dataKey="value" fill="#58a6ff" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {!alertId && (
        <p className="text-gray-400">Select an alert from the dashboard and click Explain.</p>
      )}
    </div>
  );
}

export default function ExplainPage() {
  return (
    <Suspense fallback={<p className="p-4 text-gray-400">Loading...</p>}>
      <ExplainPageInner />
    </Suspense>
  );
}
