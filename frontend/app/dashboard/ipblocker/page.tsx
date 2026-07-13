'use client';

import { useEffect, useMemo, useState } from 'react';
import { removeIpRule, recommendActionFromSeverity, type IpBlockAction, type IpRule, readIpRules, upsertIpRule } from '@/lib/ipBlocker';

function isLikelyIp(value: string): boolean {
  const v = value.trim();
  if (!v) return false;
  // Allow IPv4 (simple) and IPv6-ish / hostnames (len guard) without being overly strict.
  return v.length <= 64;
}

export default function IpBlockerPage() {
  const [rules, setRules] = useState<IpRule[]>([]);
  const [ip, setIp] = useState('');
  const [severity, setSeverity] = useState('medium');
  const recommended = useMemo<IpBlockAction>(() => recommendActionFromSeverity(severity), [severity]);
  const [action, setAction] = useState<IpBlockAction>(recommended);
  const [blockedIPs, setBlockedIPs] = useState<string[]>([]);

  useEffect(() => {
    const interval = setInterval(() => {
      fetch("http://127.0.0.1:9000/blocked-ips")
        .then(res => res.json())
        .then(data => setBlockedIPs(data.blocked_ips))
        .catch(err => console.log("Fetch error:", err));
    }, 5000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    setAction(recommended);
  }, [recommended]);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const params = new URLSearchParams(window.location.search);
    const qpIp = params.get('ip');
    const qpSeverity = params.get('severity');
    if (qpIp) setIp(qpIp);
    if (qpSeverity) setSeverity(qpSeverity);
  }, []);

  const filtered = useMemo(() => {
    const needle = ip.trim().toLowerCase();
    if (!needle) return rules;
    return rules.filter((r) => r.ip.toLowerCase().includes(needle));
  }, [ip, rules]);

  const canSubmit = isLikelyIp(ip);

  return (
    <div className="max-w-7xl mx-auto p-4 space-y-6">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-soc-green font-mono">IP BLOCKER</h2>
          <p className="text-sm text-gray-400">
            Create rules to <span className="text-soc-red">block</span> or <span className="text-soc-green">allow</span> a specific address.
            The default action is recommended from the selected severity.
          </p>
        </div>
        <a href="/dashboard" className="text-sm text-soc-blue hover:underline">
          Back to Alerts
        </a>
      </div>

      <div className="border border-soc-border rounded-lg bg-soc-panel p-4 space-y-3">
        <h3 className="text-soc-blue font-semibold">Add / update rule</h3>
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-5">
            <label className="block text-xs text-gray-400 mb-1">IP / address</label>
            <input
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="e.g. 192.168.1.10"
              className="w-full px-3 py-2 rounded bg-soc-bg border border-soc-border text-gray-200 font-mono"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-gray-400 mb-1">Severity (recommendation)</label>
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className="w-full px-3 py-2 rounded bg-soc-bg border border-soc-border text-gray-200"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-gray-400 mb-1">Action</label>
            <select
              value={action}
              onChange={(e) => setAction(e.target.value as IpBlockAction)}
              className="w-full px-3 py-2 rounded bg-soc-bg border border-soc-border text-gray-200"
            >
              <option value="allow">Allow</option>
              <option value="block">Block</option>
            </select>
          </div>
          <div className="md:col-span-2 flex gap-2">
            <button
              disabled={!canSubmit}
              onClick={() => {
                const next = upsertIpRule({ ip, action, lastSeverity: severity, source: 'ipblocker' });
                setRules(next);
              }}
              className={`w-full px-3 py-2 rounded border ${
                canSubmit ? 'border-soc-green text-soc-green hover:bg-soc-green/10' : 'border-soc-border text-gray-500 cursor-not-allowed'
              }`}
            >
              Save
            </button>
          </div>
        </div>
        <div className="text-xs text-gray-400">
          Recommended: <span className={recommended === 'block' ? 'text-soc-red font-semibold' : 'text-soc-green font-semibold'}>{recommended.toUpperCase()}</span>
          {recommended === 'block' ? ' for High/Critical' : ' for Medium/Low/Info'}
        </div>
      </div>

      <div className="border border-soc-border rounded-lg bg-soc-panel overflow-hidden">
        <div className="px-4 py-3 border-b border-soc-border flex items-center justify-between">
          <h3 className="text-soc-blue">Rules</h3>
          <span className="text-xs text-gray-400">{rules.length} total</span>
        </div>

        {rules.length === 0 ? (
          <p className="p-4 text-gray-400 text-sm">No rules yet. Add one above or from the Alerts table Actions.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-soc-bg">
                <tr>
                  <th className="text-left p-2 font-mono">IP</th>
                  <th className="text-left p-2">Action</th>
                  <th className="text-left p-2">Last severity</th>
                  <th className="text-left p-2">Updated</th>
                  <th className="text-left p-2">Source</th>
                  <th className="text-left p-2">Manage</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((r) => (
                  <tr key={r.ip} className="border-t border-soc-border hover:bg-soc-bg/50">
                    <td className="p-2 font-mono text-soc-blue">{r.ip}</td>
                    <td className="p-2">
                      <span
                        className={`px-2 py-0.5 rounded border text-xs ${
                          r.action === 'block'
                            ? 'border-soc-red text-soc-red bg-soc-red/10'
                            : 'border-soc-green text-soc-green bg-soc-green/10'
                        }`}
                      >
                        {r.action.toUpperCase()}
                      </span>
                    </td>
                    <td className="p-2 font-mono text-xs text-gray-300">{r.lastSeverity || '-'}</td>
                    <td className="p-2 font-mono text-xs text-gray-400">
                      {r.updatedAt ? new Date(r.updatedAt).toLocaleString() : '-'}
                    </td>
                    <td className="p-2 text-xs text-gray-400">{r.source || '-'}</td>
                    <td className="p-2">
                      <div className="flex gap-2 flex-wrap">
                        <button
                          onClick={() => setRules(upsertIpRule({ ip: r.ip, action: 'allow', lastSeverity: r.lastSeverity, source: 'ipblocker' }))}
                          className="text-xs px-2 py-1 rounded border border-soc-green text-soc-green hover:bg-soc-green/10"
                        >
                          Allow
                        </button>
                        <button
                          onClick={() => setRules(upsertIpRule({ ip: r.ip, action: 'block', lastSeverity: r.lastSeverity, source: 'ipblocker' }))}
                          className="text-xs px-2 py-1 rounded border border-soc-red text-soc-red hover:bg-soc-red/10"
                        >
                          Block
                        </button>
                        <button
                          onClick={() => setRules(removeIpRule(r.ip))}
                          className="text-xs px-2 py-1 rounded border border-soc-border text-gray-300 hover:bg-soc-bg"
                        >
                          Remove
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="bg-red-100/10 border border-red-500/30 p-4 rounded-xl mt-4">
        <h2 className="text-lg font-bold text-red-500">🚫 Live Blocked IPs (Backed)</h2>
        {blockedIPs.length === 0 ? (
          <p className="text-gray-500 text-sm mt-2">No blocked IPs actively rejected by firewall layer.</p>
        ) : (
          <ul className="mt-3 bg-soc-bg rounded p-3 font-mono space-y-1">
            {blockedIPs.map((bip, index) => (
              <li key={index} className="text-red-400">
                {bip}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

