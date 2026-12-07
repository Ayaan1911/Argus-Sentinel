import React, { useEffect, useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { ArrowLeft, Loader2, AlertTriangle, AlertCircle, Info, ArrowRight, ShieldAlert, ShieldCheck, GitCompare, ChevronDown, ChevronUp, RotateCw } from 'lucide-react';
import client from '../api/client';
import SeverityBadge from '../components/SeverityBadge';
import StatusPill from '../components/StatusPill';
import RiskScore from '../components/RiskScore';
import ReasoningBreakdown from '../components/ReasoningBreakdown';
import AudienceSelector from '../components/AudienceSelector';
import ScanComparison from '../components/ScanComparison';
import SafeLink from '../components/SafeLink';

const PAGE_SIZE = 50;
const DEMO_MODE = import.meta.env.VITE_DEMO_MODE === 'true';
const STAGE_ORDER = ['firewall', 'subfinder', 'httpx', 'nmap', 'nuclei'];
const STAGE_LABELS = { firewall: 'Egress guard', subfinder: 'Subfinder', httpx: 'Httpx', nmap: 'Nmap', nuclei: 'Nuclei' };
const STAGE_TYPE = { subfinder: 'subdomain', httpx: 'technology', nmap: 'port', nuclei: 'vulnerability' };

// Why discovered hosts were held back from a scanner (scan_tasks._scope_reason).
const DROP_REASONS = {
  blocked_address: 'resolved to a blocked address',
  unresolvable: 'did not resolve',
  out_of_scope: "outside the target's domain",
  invalid: 'not a valid host',
};

// "3 hosts dropped: 2 resolved to a blocked address, 1 did not resolve", or
// null when the stage dropped nothing. Unknown reason codes show as sent.
export function describeDropped(dropped) {
  const count = Number(dropped?.count);
  if (!Number.isFinite(count) || count <= 0) return null;
  const reasons = Object.entries(dropped.reasons || {})
    .map(([code, n]) => `${n} ${DROP_REASONS[code] || String(code).replace(/_/g, ' ')}`);
  return `${count} ${count === 1 ? 'host' : 'hosts'} dropped${reasons.length ? `: ${reasons.join(', ')}` : ''}`;
}

export function StageStatusBar({ stageStatus, findings, summary }) {
  if (!stageStatus || Object.keys(stageStatus).length === 0) return null;
  return (
    <div className="editorial-stages-status">
      {STAGE_ORDER.filter(stage => stageStatus[stage]).map(stage => {
        const s = stageStatus[stage];
        const count = summary?.by_type?.[STAGE_TYPE[stage]] ?? findings.filter(f => f.type === STAGE_TYPE[stage]).length;
        const isOk = s.status === 'success';
        // A stage that succeeded with partial results (nuclei stopped early or
        // hit its stage timeout) must not look identical to a complete run.
        const partialReason = s.timed_out ? 'timed out, partial results'
          : s.stopped_early ? 'stopped early: host error limit reached' : null;
        const pill = partialReason ? 'partial' : isOk ? 'success' : 'failed';
        const droppedText = describeDropped(s.dropped);
        return (
          <div
            key={stage}
            className="editorial-stage-status"
            title={s.detail || ''}
          >
            <span className="font-bold uppercase text-textpri">{STAGE_LABELS[stage]}</span>
            <StatusPill status={pill}>
              {partialReason
                ? `${count} found (${partialReason})`
                : isOk ? `${count} found` : `${s.status}${s.detail ? ` (${s.detail})` : ''}`}
            </StatusPill>
            {droppedText && (
              <span title="These hosts were found by subfinder but not scanned: their addresses were checked again just before this tool ran.">
                <StatusPill status="partial">{droppedText}</StatusPill>
              </span>
            )}
          </div>
        );
      })}
    </div>
  );
}

const TERMINAL_STATUSES = ['completed', 'failed'];

// Backoff schedule: fast while a scan is likely to finish soon, slower the
// longer it runs, so a long scan doesn't keep hammering the status endpoint.
export function nextPollDelay(elapsedMs) {
  if (elapsedMs < 30000) return 3000;   // first 30s: every 3s
  if (elapsedMs < 120000) return 5000;  // 30s-2min: every 5s
  return 10000;                          // 2min+: every 10s
}

// Remount per scan, so opening another scan (Rescan, a comparison link) never
// shows the previous scan's findings while the new one loads.
export default function ScanDetail() {
  const { scan_id } = useParams();
  return <ScanDetailView key={scan_id} />;
}

function ScanDetailView() {
  const { scan_id } = useParams();
  const navigate = useNavigate();
  const [rescanning, setRescanning] = useState(false);
  const [rescanError, setRescanError] = useState('');
  const [scanMeta, setScanMeta] = useState(null); // { target, audience } — from the lightweight status poll
  const [summary, setSummary] = useState(null);
  const [findings, setFindings] = useState([]);
  const [status, setStatus] = useState('pending');
  const [stageStatus, setStageStatus] = useState({});
  const [loading, setLoading] = useState(true);
  const [notFound, setNotFound] = useState(false);
  const [selectedFindingId, setSelectedFindingId] = useState(null);
  const [audience, setAudience] = useState('');
  const [scanHistory, setScanHistory] = useState([]);
  const [historyHasMore, setHistoryHasMore] = useState(false);
  const [historyError, setHistoryError] = useState('');
  const [compareOpen, setCompareOpen] = useState(false);
  const [loadingMoreFindings, setLoadingMoreFindings] = useState(false);
  const [findingsError, setFindingsError] = useState('');

  const fetchFullScanData = async (target, status) => {
    try {
      const sumRes = await client.get(`/findings/scan/${scan_id}/summary`);
      setSummary(sumRes.data);
      const findRes = await client.get(`/findings/scan/${scan_id}?limit=${PAGE_SIZE}`);
      setFindings(findRes.data);
      if (findRes.data.length > 0 && !selectedFindingId) {
        setSelectedFindingId(findRes.data[0].id);
        if (findRes.data[0].audience_guidance) {
          const keys = Object.keys(findRes.data[0].audience_guidance);
          if (keys.length > 0) setAudience(keys[0]);
        }
      }
    } catch (err) {
      console.error("Failed to fetch full scan data", err);
      setFindingsError('Could not load findings. Try again.');
    }

    // Only meaningful for the "compare to previous scan" section, and only
    // for a completed scan (comparing against a failed one isn't useful and
    // the diff endpoint rejects it) — a failure here shouldn't block the
    // rest of the scan detail page.
    if (status === 'completed') {
      try {
        const histRes = await client.get(`/scans/target/${target}/history?limit=${PAGE_SIZE}`);
        setScanHistory(histRes.data);
        setHistoryHasMore(histRes.data.length === PAGE_SIZE);
      } catch (histErr) {
        console.error("Failed to fetch scan history", histErr);
      }
    }
  };

  // Starts a fresh scan of the same target and audience, skipping the API's
  // 24 h reuse of a completed scan. Self-hosted only: the public demo's API
  // refuses it (that reuse protects the shared daily ceiling).
  const handleRescan = async () => {
    if (rescanning) return;
    setRescanning(true);
    setRescanError('');
    try {
      const res = await client.post('/scans/', {
        target: scanMeta.target, audience: scanMeta.audience, force_rescan: true,
      });
      navigate(`/scan/${res.data.id}`);
    } catch (err) {
      setRescanError('Could not start a new scan. Try again.');
    } finally {
      setRescanning(false);
    }
  };

  const loadMoreFindings = async () => {
    if (loadingMoreFindings) return;
    setLoadingMoreFindings(true);
    setFindingsError('');
    try {
      const res = await client.get(`/findings/scan/${scan_id}?limit=${PAGE_SIZE}&offset=${findings.length}`);
      setFindings(prev => [...prev, ...res.data]);
    } catch (err) {
      setFindingsError('Could not load findings. Try again.');
    } finally {
      setLoadingMoreFindings(false);
    }
  };

  const loadOlderHistory = async () => {
    setHistoryError('');
    try {
      const res = await client.get(`/scans/target/${scanMeta.target}/history?limit=${PAGE_SIZE}&offset=${scanHistory.length}`);
      setScanHistory(prev => [...prev, ...res.data]);
      setHistoryHasMore(res.data.length === PAGE_SIZE);
    } catch (err) {
      setHistoryError('Could not load older comparisons. Try again.');
    }
  };

  useEffect(() => {
    let timeoutId = null;
    let cancelled = false;
    const pollStartTime = Date.now();

    const poll = async () => {
      try {
        const statRes = await client.get(`/scans/${scan_id}/status`);
        if (cancelled) return;

        setScanMeta({ target: statRes.data.target, audience: statRes.data.audience });
        setStatus(statRes.data.status);
        setStageStatus(statRes.data.stage_status || {});
        setLoading(false);

        if (TERMINAL_STATUSES.includes(statRes.data.status)) {
          // Comparison only makes sense for a completed scan — pass status
          // explicitly rather than reading the `status` state var, which
          // hasn't necessarily re-rendered with setStatus above yet.
          await fetchFullScanData(statRes.data.target, statRes.data.status); // fetch the full findings payload exactly once
          return; // terminal — stop polling entirely
        }
      } catch (err) {
        console.error("Failed to check status", err);
        if (err.response?.status === 404) {
          setNotFound(true);
          setLoading(false);
          return; // scan doesn't exist — stop polling
        }
        // transient error (network blip, timeout) — keep polling
      }

      if (!cancelled) {
        timeoutId = setTimeout(poll, nextPollDelay(Date.now() - pollStartTime));
      }
    };

    poll();

    return () => {
      cancelled = true;
      if (timeoutId) clearTimeout(timeoutId);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scan_id]);

  // Keyboard navigation — must stay here (before any early returns) to satisfy Rules of Hooks
  useEffect(() => {
    const handleKeyDown = (e) => {
      if (!findings.length || !selectedFindingId) return;
      const idx = findings.findIndex(f => f.id === selectedFindingId);
      if (e.key === 'ArrowDown' && idx < findings.length - 1) {
        e.preventDefault();
        setSelectedFindingId(findings[idx + 1].id);
      } else if (e.key === 'ArrowUp' && idx > 0) {
        e.preventDefault();
        setSelectedFindingId(findings[idx - 1].id);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [findings, selectedFindingId]);

  if (loading) {
    return (
      <div className="max-w-6xl mx-auto space-y-6 animate-pulse">
        <div className="flex items-center gap-4 border-b border-bordercolor pb-4">
          <div className="w-8 h-8 bg-surface rounded"></div>
          <div className="space-y-2">
            <div className="h-7 w-64 bg-surface rounded"></div>
            <div className="h-4 w-32 bg-surface/70 rounded"></div>
          </div>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
          {[...Array(5)].map((_, i) => <div key={i} className="h-20 bg-surface rounded-lg"></div>)}
        </div>
        <div className="h-2 w-full bg-surface rounded-full"></div>
        <div className="flex gap-6">
          <div className="w-1/3 flex flex-col gap-2">
            {[...Array(4)].map((_, i) => <div key={i} className="h-20 bg-surface rounded-lg"></div>)}
          </div>
          <div className="w-2/3 h-96 bg-surface rounded-lg"></div>
        </div>
      </div>
    );
  }
  if (notFound || !scanMeta) return <div className="text-danger">Scan not found</div>;

  const isRunning = status === 'pending' || status === 'running';

  const selectedFinding = findings.find(f => f.id === selectedFindingId);

  return (
    <div className="editorial-investigation">
      <div className="editorial-page-head">
        <Link to="/dashboard" className="editorial-back"><ArrowLeft size={16} /> Scan ledger</Link>
        <div className="editorial-kicker">Investigation / scan report</div>
        <div>
          <div className="editorial-page-title-row">
            <h1>{scanMeta.target}</h1>
            <StatusPill status={status} />
            {!DEMO_MODE && TERMINAL_STATUSES.includes(status) && (
              <button type="button" className="editorial-button" onClick={handleRescan} disabled={rescanning}>
                <RotateCw size={14} aria-hidden="true" /> {rescanning ? 'Starting...' : 'Rescan'}
              </button>
            )}
          </div>
          {rescanError && <div className="editorial-alert" role="alert">{rescanError}</div>}
          <p>Audience profile: <span className="capitalize">{(scanMeta.audience || '').replace('_', ' ')}</span></p>
        </div>
      </div>

      <StageStatusBar stageStatus={stageStatus} findings={findings} summary={summary} />
      {status === 'failed' && findings.length > 0 && (
        <div role="alert" className="rounded-lg border border-sev-critical/40 bg-sev-critical/10 p-4 text-textpri">
          Scan incomplete: one or more scanner stages failed. The findings below are partial and cannot establish that the target is secure.
        </div>
      )}

      {status === 'completed' && scanHistory.filter(h => h.id !== scan_id).length > 0 && (
        <div className="glass rounded-xl">
          <button
            onClick={() => setCompareOpen(o => !o)}
            className="w-full flex items-center justify-between px-4 py-3.5 text-left"
          >
            <span className="flex items-center gap-2 font-bold uppercase tracking-[0.12em] text-textpri text-xs">
              <GitCompare size={16} className="text-accent" /> Compare to previous scan
            </span>
            {compareOpen ? <ChevronUp size={16} className="text-textmut" /> : <ChevronDown size={16} className="text-textmut" />}
          </button>
          {compareOpen && (
            <div className="px-4 pb-4 border-t border-white/[0.06] pt-4">
              <ScanComparison scanId={scan_id} history={scanHistory} />
              {historyHasMore && (
                <button type="button" onClick={loadOlderHistory} className="mt-3 text-sm text-accent hover:underline">
                  Load older comparisons
                </button>
              )}
              {historyError && <p role="alert" className="mt-2 text-sm text-danger">{historyError}</p>}
            </div>
          )}
        </div>
      )}

      {/* Combined risk / severity stats only exist once the scan is terminal
          and the full findings payload has been fetched — see fetchFullScanData. */}
      {summary && (
        <div className="editorial-summary">
          <div className="editorial-summary-cell editorial-summary-risk">
            <div className="editorial-kicker">Combined risk</div>
            <div>
              <SeverityBadge severity={summary.combined_risk_level} />
            </div>
          </div>
          {['critical', 'high', 'medium', 'low'].map(severity => (
            <div className="editorial-summary-cell" key={severity}>
              <div className="editorial-kicker">{severity}</div>
              <strong>{summary.by_severity[severity] || 0}</strong>
            </div>
          ))}
        </div>
      )}

      {/* Severity Distribution Bar */}
      {summary && summary.total_findings > 0 && (
        <div className="editorial-severity-bar">
          <div style={{ width: `${(summary.by_severity.critical / summary.total_findings) * 100}%` }} className="bg-sev-critical"></div>
          <div style={{ width: `${(summary.by_severity.high / summary.total_findings) * 100}%` }} className="bg-sev-high"></div>
          <div style={{ width: `${(summary.by_severity.medium / summary.total_findings) * 100}%` }} className="bg-sev-medium"></div>
          <div style={{ width: `${(summary.by_severity.low / summary.total_findings) * 100}%` }} className="bg-sev-low"></div>
          <div style={{ width: `${(summary.by_severity.informational / summary.total_findings) * 100}%` }} className="bg-sev-info"></div>
        </div>
      )}

      <div>
        <div className="editorial-section-line"><h2>Findings</h2><span>{summary?.total_findings ?? findings.length} recorded</span></div>
        
        {isRunning && findings.length === 0 ? (
          <div className="bg-card/80 backdrop-blur-md border border-bordercolor rounded-lg p-12 text-center flex flex-col items-center">
            <Loader2 className="animate-spin text-accent mb-6" size={32} />
            <h4 className="text-lg font-medium text-textpri mb-4">Scan in Progress</h4>
            
            <div className="flex items-center justify-center gap-3 text-sm font-mono mt-4">
              <span className="text-accent animate-pulse">Subfinder</span>
              <ArrowRight size={14} className="text-textmut" />
              <span className="text-accent animate-pulse" style={{animationDelay: '0.2s'}}>Httpx</span>
              <ArrowRight size={14} className="text-textmut" />
              <span className="text-accent animate-pulse" style={{animationDelay: '0.4s'}}>Nmap</span>
              <ArrowRight size={14} className="text-textmut" />
              <span className="text-accent animate-pulse" style={{animationDelay: '0.6s'}}>Nuclei</span>
            </div>
            
            <p className="text-textmut mt-6 max-w-md">Argus Sentinel is actively discovering and reasoning over the attack surface. Findings will appear once the scan completes.</p>
          </div>
        ) : findings.length === 0 ? (
          <div className="bg-card/80 backdrop-blur-md border border-bordercolor rounded-lg p-12 text-center">
            {status === 'completed' && summary?.total_findings === 0 ? (
              <>
                <div className="text-success mb-4 flex justify-center"><ShieldCheck size={40} /></div>
                <div className="text-lg font-medium text-textpri">Target Appears Secure</div>
                <div className="text-textmut mt-2">No vulnerabilities or exposures were detected on this target.</div>
              </>
            ) : status === 'completed' ? (
              <>
                <div className="text-textmut mb-2">Findings have not loaded yet.</div>
                <button type="button" onClick={loadMoreFindings} disabled={loadingMoreFindings}
                  className="text-accent hover:underline disabled:opacity-50">Retry loading findings</button>
                {findingsError && <p role="alert" className="text-danger mt-2">{findingsError}</p>}
              </>
            ) : status === 'failed' ? (
              <>
                <div className="text-sev-critical mb-2 flex justify-center"><AlertTriangle size={32} /></div>
                <div className="text-lg font-medium text-textpri">Scan Failed</div>
                <div className="text-textmut">The target may be unreachable or the scanners encountered an error.</div>
              </>
            ) : (
              <div className="text-textmut">No findings discovered.</div>
            )}
          </div>
        ) : (
          <div className="editorial-finding-grid">
            {/* LEFT PANE: List */}
            <div className="editorial-finding-list">
              {findings.map(f => {
                const isSelected = selectedFindingId === f.id;
                return (
                  <button
                    key={f.id}
                    onClick={() => {
                      setSelectedFindingId(f.id);
                      if (f.audience_guidance) {
                        const keys = Object.keys(f.audience_guidance);
                        if (keys.length > 0 && !keys.includes(audience)) setAudience(keys[0]);
                      }
                    }}
                    className={`editorial-finding-row ${isSelected ? 'is-selected' : ''}`}
                    aria-pressed={isSelected}
                  >
                    <div className="editorial-finding-row-meta">
                      <SeverityBadge severity={f.severity} />
                      <span className="editorial-finding-score">{f.final_risk_score.toFixed(1)}</span>
                    </div>
                    <div className="editorial-finding-row-title">{f.title}</div>
                    <div className="editorial-kicker">{f.type}</div>
                  </button>
                );
              })}
              {summary?.total_findings > findings.length && (
                <button type="button" onClick={loadMoreFindings} disabled={loadingMoreFindings}
                  className="p-3 text-sm text-accent hover:underline disabled:opacity-50">
                  {loadingMoreFindings ? 'Loading…' : 'Load more findings'}
                </button>
              )}
              {findingsError && <p role="alert" className="text-sm text-danger">{findingsError}</p>}
            </div>

            {/* RIGHT PANE: Details */}
            {selectedFinding && (
              <div className="editorial-finding-detail">
                <div className="flex flex-col md:flex-row gap-8 items-start border-b border-bordercolor pb-6">
                  <div className="flex-1 space-y-4">
                    <div className="flex items-center gap-3">
                      <SeverityBadge severity={selectedFinding.severity} />
                      <span className="text-textmut uppercase tracking-wider text-xs font-bold border border-bordercolor px-2 py-0.5 rounded bg-surface">{selectedFinding.type}</span>
                    </div>
                    <h2>{selectedFinding.title}</h2>
                    <p className="text-textmut text-sm leading-relaxed">{selectedFinding.technical_impact}</p>
                  </div>
                  <div className="editorial-score-panel">
                    <div className="text-[10px] uppercase font-bold text-textmut tracking-[0.25em]">Risk Score</div>
                    <RiskScore score={selectedFinding.final_risk_score} />
                    <div className="text-[10px] text-textmut mt-1 font-mono uppercase tracking-wider">Conf: {(selectedFinding.confidence * 100).toFixed(0)}%</div>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  <div className="space-y-6">
                    <ReasoningBreakdown breakdown={selectedFinding.reasoning_breakdown} />
                    
                    {selectedFinding.business_impact && (
                      <div className="bg-surface border border-bordercolor rounded-lg overflow-hidden">
                        <div className="bg-background/50 px-4 py-3 border-b border-bordercolor font-semibold text-sm flex items-center gap-2">
                          <AlertCircle size={16} className="text-warning" /> Business Impact
                        </div>
                        <div className="p-4 text-textpri text-sm">
                          {selectedFinding.business_impact}
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="space-y-6">
                    <div className="bg-surface border border-bordercolor rounded-lg overflow-hidden flex flex-col h-full">
                      <div className="bg-background/50 px-4 py-3 border-b border-bordercolor flex justify-between items-center text-sm">
                        <div className="font-semibold flex items-center gap-2">
                          <Info size={16} className="text-accent" /> Targeted Guidance
                        </div>
                      </div>
                      <div className="p-3 border-b border-bordercolor bg-card">
                        <AudienceSelector selected={audience} onChange={setAudience} />
                      </div>
                      <div className="p-4 text-textpri text-sm leading-relaxed whitespace-pre-wrap flex-1">
                        {selectedFinding.audience_guidance?.[audience] || <span className="text-textmut italic">No guidance available for this persona.</span>}
                      </div>
                    </div>
                  </div>
                </div>

                {(selectedFinding.recommended_actions?.length > 0 || selectedFinding.learning_resources?.length > 0) && (
                  <div className="grid grid-cols-1 gap-6 mt-6">
                    {selectedFinding.recommended_actions?.length > 0 && (
                      <div className="bg-surface border border-bordercolor rounded-lg p-5">
                        <h3 className="font-semibold text-textpri mb-3 text-sm flex items-center gap-2"><ShieldAlert size={16} className="text-success" /> Recommended Actions</h3>
                        <ul className="space-y-2">
                          {selectedFinding.recommended_actions.map((act, i) => (
                            <li key={i} className="text-sm text-textmut flex gap-2"><span className="text-success">▹</span> {act}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {selectedFinding.learning_resources?.length > 0 && (
                      <div className="bg-surface border border-bordercolor rounded-lg p-5">
                        <h3 className="font-semibold text-textpri mb-3 text-sm flex items-center gap-2"><ArrowRight size={16} className="text-accent" /> Learning Resources</h3>
                        <ul className="space-y-2">
                          {selectedFinding.learning_resources.map((res, i) => (
                            <li key={i} className="text-sm text-accent hover:underline flex gap-2"><span className="text-textmut">▹</span> <SafeLink href={res}>{res}</SafeLink></li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
