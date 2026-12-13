import React, { useMemo, useRef, useState } from 'react';
import {
  ArrowRightLeft,
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileUp,
  RotateCcw,
  Search,
  Trash2,
} from 'lucide-react';
import {
  RedactionMode,
  RedactionResult,
  Severity,
  restoreText,
} from '../core/cloakline';
import { SAMPLE_PRESETS, SamplePreset } from '../core/samples';

interface WorkbenchViewProps {
  rawInput: string;
  onRawInputChange: (value: string) => void;
  mode: RedactionMode;
  onModeChange: (mode: RedactionMode) => void;
  result: RedactionResult;
  activePresetId: string;
  onSelectPreset: (preset: SamplePreset) => void;
  restoreInput: string;
  onRestoreInputChange: (value: string) => void;
  onCopySuccess: (label: string) => void;
}

const SEVERITY_TEXT_STYLES: Record<Severity, string> = {
  critical: 'text-red-700 font-semibold',
  high: 'text-amber-700 font-semibold',
  standard: 'text-sky-700 font-medium',
};

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  standard: 'Standard',
};

const TOKEN_HIGHLIGHT_STYLES: Record<Severity, string> = {
  critical: 'bg-red-50 text-red-800 border-b border-red-300',
  high: 'bg-amber-50 text-amber-900 border-b border-amber-300',
  standard: 'bg-sky-50 text-sky-900 border-b border-sky-300',
};

function downloadFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  URL.revokeObjectURL(url);
}

export const WorkbenchView: React.FC<WorkbenchViewProps> = ({
  rawInput,
  onRawInputChange,
  mode,
  onModeChange,
  result,
  activePresetId,
  onSelectPreset,
  restoreInput,
  onRestoreInputChange,
  onCopySuccess,
}) => {
  const [paneTab, setPaneTab] = useState<'scrub' | 'restore'>('scrub');
  const [outputFormat, setOutputFormat] = useState<'highlighted' | 'plain'>('highlighted');
  const [revealOriginals, setRevealOriginals] = useState(false);
  const [vaultSearch, setVaultSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const restoreResult = useMemo(
    () => restoreText(restoreInput, result.vault),
    [restoreInput, result.vault],
  );

  const filteredVault = useMemo(() => {
    const q = vaultSearch.trim().toLowerCase();
    return result.vault.filter((entry) => {
      if (severityFilter !== 'all' && entry.severity !== severityFilter) {
        return false;
      }
      if (!q) return true;
      return (
        entry.token.toLowerCase().includes(q) ||
        entry.ruleName.toLowerCase().includes(q) ||
        entry.category.toLowerCase().includes(q) ||
        entry.frameworks.some((fw) => fw.toLowerCase().includes(q))
      );
    });
  }, [result.vault, vaultSearch, severityFilter]);

  const highlightedSegments = useMemo(() => {
    if (result.findings.length === 0) {
      return [{ text: result.redactedText, finding: null }];
    }
    const segments: Array<{ text: string; finding: (typeof result.findings)[number] | null }> = [];
    let lastPos = 0;
    for (const f of result.findings) {
      if (f.start > lastPos) {
        segments.push({ text: result.originalText.slice(lastPos, f.start), finding: null });
      }
      segments.push({ text: f.replacement, finding: f });
      lastPos = f.end;
    }
    if (lastPos < result.originalText.length) {
      segments.push({ text: result.originalText.slice(lastPos), finding: null });
    }
    return segments;
  }, [result]);

  const handleCopy = async (id: string, text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Fallback for restricted clipboard contexts
    }
    setCopiedId(id);
    onCopySuccess(label);
    window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        onRawInputChange(reader.result);
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleLoadSampleAiReply = () => {
    const preset = SAMPLE_PRESETS.find((p) => p.id === activePresetId) ?? SAMPLE_PRESETS[0];
    onRestoreInputChange(preset.sampleAiReply);
  };

  const activeFrameworksCount = (
    Object.values(result.stats.byFramework) as number[]
  ).filter((count) => count > 0).length;

  return (
    <div className="space-y-6">
      {/* KPI Summary Strip — Flat hairline-divided strip, single elevation */}
      <section
        aria-label="Redaction metrics summary"
        className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200"
      >
        <div className="px-5 py-4">
          <p className="text-xs font-medium text-slate-500">Sensitive Matches</p>
          <p
            data-testid="stat-total-findings"
            className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums"
          >
            {result.stats.totalFindings}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">
            Processed in <span className="font-mono tabular-nums">{result.stats.processingMs} ms</span>
          </p>
        </div>

        <div className="px-5 py-4">
          <p className="text-xs font-medium text-slate-500">Unique Vault Tokens</p>
          <p
            data-testid="stat-unique-tokens"
            className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums"
          >
            {result.stats.uniqueValues}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">
            Deterministic across repeats
          </p>
        </div>

        <div className="px-5 py-4">
          <p className="text-xs font-medium text-slate-500">Critical Secrets</p>
          <p
            data-testid="stat-critical-count"
            className={`mt-1 text-2xl font-semibold font-mono tabular-nums ${
              result.stats.bySeverity.critical > 0 ? 'text-red-700' : 'text-emerald-700'
            }`}
          >
            {result.stats.bySeverity.critical}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">
            {result.stats.bySeverity.high} high · {result.stats.bySeverity.standard} standard
          </p>
        </div>

        <div className="px-5 py-4">
          <p className="text-xs font-medium text-slate-500">Compliance Controls Triggered</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {activeFrameworksCount} / 4
          </p>
          <p className="mt-0.5 text-xs text-slate-500">
            GDPR · SOC 2 · PCI-DSS · HIPAA
          </p>
        </div>
      </section>

      {/* Workspace Control Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3">
          {/* Primary Workspace Mode Switch */}
          <div
            role="tablist"
            aria-label="Workbench workflow step"
            className="inline-flex items-center p-1 bg-slate-100 rounded-lg border border-slate-200/80"
          >
            <button
              type="button"
              role="tab"
              aria-selected={paneTab === 'scrub'}
              onClick={() => setPaneTab('scrub')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                paneTab === 'scrub'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              1. Scrub Input
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={paneTab === 'restore'}
              onClick={() => setPaneTab('restore')}
              className={`px-3.5 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                paneTab === 'restore'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              2. Restore Output
            </button>
          </div>

          {/* Redaction Strategy Selector */}
          {paneTab === 'scrub' && (
            <div
              role="group"
              aria-label="Redaction mode"
              className="inline-flex items-center p-1 bg-slate-100 rounded-lg border border-slate-200/80"
            >
              {(
                [
                  { id: 'token', label: 'Reversible Tokens' },
                  { id: 'mask', label: 'Partial Mask' },
                  { id: 'block', label: 'Full Block' },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onModeChange(item.id)}
                  aria-pressed={mode === item.id}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    mode === item.id
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Sample Loader & File Import Controls */}
        <div className="flex flex-wrap items-center gap-2.5">
          <label htmlFor="sample-preset-select" className="sr-only">
            Load sample dataset
          </label>
          <select
            id="sample-preset-select"
            value={activePresetId}
            onChange={(e) => {
              const found = SAMPLE_PRESETS.find((p) => p.id === e.target.value);
              if (found) onSelectPreset(found);
            }}
            className="h-9 px-3 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:border-slate-300 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
          >
            {SAMPLE_PRESETS.map((preset) => (
              <option key={preset.id} value={preset.id}>
                Sample: {preset.label}
              </option>
            ))}
          </select>

          <input
            ref={fileInputRef}
            type="file"
            accept=".txt,.log,.env,.json,.sql,.md,.yaml,.yml"
            onChange={handleFileUpload}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileUp className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            Import File
          </button>

          <button
            type="button"
            onClick={() => onRawInputChange('')}
            className="inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium text-slate-600 bg-white border border-slate-200 rounded-lg hover:text-red-700 hover:border-red-200 hover:bg-red-50/40 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            Clear
          </button>
        </div>
      </div>

      {/* Main Split View: Scrub OR Restore */}
      {paneTab === 'scrub' ? (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-stretch">
          {/* Left Editor Panel */}
          <div className="flex flex-col bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex items-center justify-between gap-4 px-5 py-3.5 border-b border-slate-200">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Raw Source Input</h2>
                <p className="text-xs text-slate-500">
                  Paste stack traces, .env files, JSON payloads, or support tickets. Runs 100% locally.
                </p>
              </div>
              <span className="text-xs text-slate-500 font-mono tabular-nums whitespace-nowrap shrink-0">
                {rawInput.length.toLocaleString()} chars
              </span>
            </div>

            <div className="flex-1 flex flex-col">
              <label htmlFor="raw-source-textarea" className="sr-only">
                Raw text to redact
              </label>
              <textarea
                id="raw-source-textarea"
                value={rawInput}
                onChange={(e) => onRawInputChange(e.target.value)}
                spellCheck={false}
                placeholder="Paste logs, .env secrets, API payloads, customer records, or prompts here..."
                className="w-full min-h-[340px] flex-1 p-5 text-[13px] leading-relaxed font-mono text-slate-800 bg-white resize-y focus:outline-none placeholder:text-slate-400"
              />
            </div>
          </div>

          {/* Right Scrubbed Output Panel */}
          <div className="flex flex-col bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Safe Scrubbed Output</h2>
                <p className="text-xs text-slate-500">
                  {result.stats.totalFindings === 0
                    ? 'No sensitive values detected under active policy'
                    : `${result.stats.totalFindings} sensitive matches safely replaced`}
                </p>
              </div>

              <div className="flex items-center gap-2">
                <div className="inline-flex items-center p-0.5 bg-slate-100 rounded-md border border-slate-200/80">
                  <button
                    type="button"
                    onClick={() => setOutputFormat('highlighted')}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      outputFormat === 'highlighted'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Highlighted
                  </button>
                  <button
                    type="button"
                    onClick={() => setOutputFormat('plain')}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      outputFormat === 'plain'
                        ? 'bg-white text-slate-900 shadow-xs'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    Plain Text
                  </button>
                </div>

                <button
                  type="button"
                  onClick={() => handleCopy('scrubbed', result.redactedText, 'Scrubbed output copied')}
                  disabled={!rawInput.trim()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedId === 'scrubbed' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                  ) : (
                    <Copy className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                  )}
                  {copiedId === 'scrubbed' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>

            <div className="flex-1 bg-slate-50/50 p-5 min-h-[340px] overflow-auto">
              {!rawInput.trim() ? (
                <div className="h-full flex flex-col items-center justify-center text-center py-12 px-4">
                  <p className="text-sm font-medium text-slate-700">No input text to scrub</p>
                  <p className="mt-1 text-xs text-slate-500 max-w-sm">
                    Paste raw logs, JSON, or environment variables on the left, or load a sample payload to inspect live detection.
                  </p>
                  <button
                    type="button"
                    onClick={() => onSelectPreset(SAMPLE_PRESETS[0])}
                    className="mt-4 px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer"
                  >
                    Load Sample Stack Trace
                  </button>
                </div>
              ) : outputFormat === 'plain' ? (
                <pre
                  data-testid="scrubbed-output-plain"
                  className="text-[13px] leading-relaxed font-mono text-slate-800 whitespace-pre-wrap break-words"
                >
                  {result.redactedText}
                </pre>
              ) : (
                <pre
                  data-testid="scrubbed-output-highlighted"
                  className="text-[13px] leading-relaxed font-mono text-slate-800 whitespace-pre-wrap break-words"
                >
                  {highlightedSegments.map((seg, idx) =>
                    seg.finding ? (
                      <mark
                        key={`${seg.finding.id}_${idx}`}
                        title={`${seg.finding.ruleName} (${SEVERITY_LABEL[seg.finding.severity]})${
                          seg.finding.validatedBy ? ` · Verified via ${seg.finding.validatedBy}` : ''
                        }`}
                        className={`px-0.5 rounded-[3px] font-medium ${
                          TOKEN_HIGHLIGHT_STYLES[seg.finding.severity]
                        }`}
                      >
                        {seg.text}
                      </mark>
                    ) : (
                      <React.Fragment key={idx}>{seg.text}</React.Fragment>
                    ),
                  )}
                </pre>
              )}
            </div>

            {mode === 'token' && result.vault.length > 0 && (
              <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 bg-white border-t border-slate-200 text-xs text-slate-600">
                <span>
                  Tokens can be restored locally after you receive an external or AI reply.
                </span>
                <button
                  type="button"
                  onClick={() => {
                    if (!restoreInput.trim()) {
                      handleLoadSampleAiReply();
                    }
                    setPaneTab('restore');
                  }}
                  className="inline-flex items-center gap-1.5 font-medium text-blue-700 hover:text-blue-800 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <ArrowRightLeft className="w-3.5 h-3.5" aria-hidden="true" />
                  Open Restore Workspace
                </button>
              </div>
            )}
          </div>
        </div>
      ) : (
        /* Reversible Restore Mode */
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-stretch">
          <div className="flex flex-col bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">
                  External / AI Response with Tokens
                </h2>
                <p className="text-xs text-slate-500">
                  Paste text containing Cloakline placeholders (e.g. &lt;EMAIL_1&gt;, &lt;DB_URI_1&gt;) to re-hydrate locally.
                </p>
              </div>
              <button
                type="button"
                onClick={handleLoadSampleAiReply}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                Load Sample AI Fix
              </button>
            </div>

            <div className="flex-1 flex flex-col">
              <label htmlFor="restore-source-textarea" className="sr-only">
                Tokenized response to restore
              </label>
              <textarea
                id="restore-source-textarea"
                value={restoreInput}
                onChange={(e) => onRestoreInputChange(e.target.value)}
                spellCheck={false}
                placeholder="Paste a response containing tokens like <EMAIL_1> or <AWS_KEY_1>..."
                className="w-full min-h-[340px] flex-1 p-5 text-[13px] leading-relaxed font-mono text-slate-800 bg-white resize-y focus:outline-none placeholder:text-slate-400"
              />
            </div>
          </div>

          <div className="flex flex-col bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Locally Restored Output</h2>
                <p className="text-xs text-slate-500">
                  <span className="font-mono tabular-nums font-medium text-emerald-700">
                    {restoreResult.restoredCount}
                  </span>{' '}
                  tokens re-hydrated from local memory vault
                  {restoreResult.unresolvedTokens.length > 0 && (
                    <>
                      {' · '}
                      <span className="text-amber-700 font-medium">
                        {restoreResult.unresolvedTokens.length} unknown tokens left unchanged
                      </span>
                    </>
                  )}
                </p>
              </div>
              <button
                type="button"
                onClick={() =>
                  handleCopy('restored', restoreResult.restoredText, 'Restored text copied')
                }
                disabled={!restoreInput.trim()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copiedId === 'restored' ? (
                  <Check className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                {copiedId === 'restored' ? 'Copied' : 'Copy Restored'}
              </button>
            </div>

            <div className="flex-1 bg-slate-50/50 p-5 min-h-[340px] overflow-auto">
              {!restoreInput.trim() ? (
                <div className="h-full flex flex-col items-center justify-center text-center py-12 px-4">
                  <p className="text-sm font-medium text-slate-700">Ready to re-hydrate tokens</p>
                  <p className="mt-1 text-xs text-slate-500 max-w-sm">
                    Paste an AI-edited patch or support draft containing tokens from your active vault, or load the sample fix to preview lossless restoration.
                  </p>
                  <button
                    type="button"
                    onClick={handleLoadSampleAiReply}
                    className="mt-4 px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer"
                  >
                    Load Sample AI Fix
                  </button>
                </div>
              ) : (
                <pre
                  data-testid="restored-output-text"
                  className="text-[13px] leading-relaxed font-mono text-slate-800 whitespace-pre-wrap break-words"
                >
                  {restoreResult.restoredText}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Local Mapping Vault Table */}
      <section
        aria-labelledby="vault-table-heading"
        className="bg-white border border-slate-200 rounded-xl overflow-hidden"
      >
        <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <h2 id="vault-table-heading" className="text-sm font-semibold text-slate-900">
              Local Session Mapping Vault
            </h2>
            <p className="text-xs text-slate-500">
              Stored strictly in browser memory for deterministic deduplication and lossless restoration.
            </p>
          </div>

          <div className="flex flex-wrap xl:flex-nowrap items-center gap-2 shrink-0">
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <label htmlFor="vault-search-input" className="sr-only">
                Search vault entries
              </label>
              <input
                id="vault-search-input"
                type="text"
                value={vaultSearch}
                onChange={(e) => setVaultSearch(e.target.value)}
                placeholder="Filter tokens..."
                className="h-8 w-40 pl-8 pr-2.5 text-xs text-slate-800 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
              />
            </div>

            <div className="inline-flex items-center p-0.5 bg-slate-100 rounded-lg border border-slate-200/80">
              {(['all', 'critical', 'high', 'standard'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md capitalize transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    severityFilter === sev
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setRevealOriginals((v) => !v)}
              className="inline-flex items-center gap-1.5 h-8 px-3 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {revealOriginals ? (
                <EyeOff className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              ) : (
                <Eye className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              )}
              {revealOriginals ? 'Hide Originals' : 'Reveal Originals'}
            </button>

            <button
              type="button"
              disabled={result.vault.length === 0}
              onClick={() =>
                downloadFile(
                  'cloakline-local-vault.json',
                  JSON.stringify(
                    {
                      warning: 'LOCAL SECRET MAPPING VAULT — DO NOT COMMIT OR SHARE',
                      generatedAt: new Date().toISOString(),
                      entries: result.vault,
                    },
                    null,
                    2,
                  ),
                  'application/json',
                )
              }
              className="inline-flex items-center gap-1.5 h-8 px-3 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
              Export Vault
            </button>
          </div>
        </div>

        {filteredVault.length === 0 ? (
          <div className="px-5 py-10 text-center">
            <p className="text-sm font-medium text-slate-700">
              {result.vault.length === 0
                ? 'No sensitive values captured in this session'
                : 'No vault entries match your current filter'}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {result.vault.length === 0
                ? 'Your current input is clean under all enabled detection rules.'
                : 'Try clearing the search query or switching severity back to All.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th scope="col" className="py-2.5 px-5 whitespace-nowrap">
                    Token Placeholder
                  </th>
                  <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                    Detector Rule
                  </th>
                  <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                    Severity
                  </th>
                  <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                    Compliance
                  </th>
                  <th scope="col" className="py-2.5 px-4 text-right whitespace-nowrap">
                    Hits
                  </th>
                  <th scope="col" className="py-2.5 px-5 whitespace-nowrap">
                    Captured Value
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {filteredVault.map((entry) => (
                  <tr key={entry.token} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-2.5 px-5 font-mono font-medium text-slate-900 whitespace-nowrap">
                      {entry.token}
                    </td>
                    <td className="py-2.5 px-4 text-slate-700 whitespace-nowrap">
                      {entry.ruleName}
                    </td>
                    <td className={`py-2.5 px-4 whitespace-nowrap ${SEVERITY_TEXT_STYLES[entry.severity]}`}>
                      {SEVERITY_LABEL[entry.severity]}
                    </td>
                    <td className="py-2.5 px-4 text-slate-500 whitespace-nowrap">
                      {entry.frameworks.join(' · ')}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                      {entry.count}
                    </td>
                    <td className="py-2.5 px-5 font-mono text-slate-600 max-w-[260px] truncate">
                      {revealOriginals
                        ? entry.original
                        : `${entry.original.slice(0, 3)}${'•'.repeat(Math.min(12, Math.max(4, entry.original.length - 5)))}${entry.original.slice(-2)}`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
