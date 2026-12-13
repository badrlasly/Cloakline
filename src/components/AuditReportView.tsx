import React, { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Download, Info } from 'lucide-react';
import {
  BuiltAuditReport,
  ComplianceFramework,
  RedactionResult,
  buildSaltedAuditReport,
} from '../core/cloakline';

interface AuditReportViewProps {
  result: RedactionResult;
  sourceLabel: string;
  activeRuleIds: string[];
  onCopySuccess: (label: string) => void;
}

const FRAMEWORK_CONTROLS: Array<{
  id: ComplianceFramework;
  clause: string;
  requirement: string;
}> = [
  {
    id: 'GDPR',
    clause: 'Article 32 — Pseudonymization & Data Minimization',
    requirement:
      'Replaces personal identifiers (emails, phone numbers, IBANs, IP addresses) with reversible pseudonyms prior to external processing.',
  },
  {
    id: 'SOC2',
    clause: 'CC6.1 — Logical Access & Credential Hygiene',
    requirement:
      'Prevents API keys, database connection strings, JWTs, and private keys from leaking into third-party logs, bug trackers, or AI tools.',
  },
  {
    id: 'PCI-DSS',
    clause: 'Requirement 3.4 — Render Account Data Unreadable',
    requirement:
      'Verifies payment card PANs via Luhn checksum and IBANs via ISO 13616 Mod-97 before masking or tokenizing financial payloads.',
  },
  {
    id: 'HIPAA',
    clause: '45 CFR 164.514(b) — Safe Harbor De-Identification',
    requirement:
      'Strips direct personal identifiers including Social Security Numbers, telephone numbers, and email contacts from shared records.',
  },
];

function downloadReport(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const AuditReportView: React.FC<AuditReportViewProps> = ({
  result,
  sourceLabel,
  activeRuleIds,
  onCopySuccess,
}) => {
  const [format, setFormat] = useState<'markdown' | 'json'>('markdown');
  const [copied, setCopied] = useState(false);
  const [report, setReport] = useState<BuiltAuditReport | null>(null);

  const timestampIso = useMemo(() => new Date().toISOString(), [result.redactedText]);

  useEffect(() => {
    let cancelled = false;
    buildSaltedAuditReport(result, {
      sourceLabel,
      timestampIso,
      activeRuleIds,
    }).then((built) => {
      if (!cancelled) {
        setReport(built);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [result, sourceLabel, timestampIso, activeRuleIds]);

  const certificateText = useMemo(() => {
    if (!report) return 'Generating per-report salted SHA-256 evidence record...';
    return format === 'markdown' ? report.markdown : report.json;
  }, [report, format]);

  const handleCopy = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(certificateText);
    } catch {
      // Ignore fallback
    }
    setCopied(true);
    onCopySuccess(`Sanitization record (${format.toUpperCase()}) copied`);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-slate-900">
            Sanitization Evidence & Zero-Leak Audit Record
          </h2>
          <p className="text-xs text-slate-500">
            Records detection rules applied (<span className="font-mono tabular-nums font-medium text-slate-700">{activeRuleIds.length}</span> active) and ephemeral salted SHA-256 fingerprints—never raw secrets or vault mappings.
          </p>
        </div>

        <div className="flex flex-wrap lg:flex-nowrap items-center gap-2 shrink-0">
          <div className="inline-flex items-center p-0.5 bg-slate-100 rounded-lg border border-slate-200/80">
            <button
              type="button"
              onClick={() => setFormat('markdown')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                format === 'markdown'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Markdown
            </button>
            <button
              type="button"
              onClick={() => setFormat('json')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                format === 'json'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              JSON Ledger
            </button>
          </div>

          <button
            type="button"
            disabled={!report}
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            )}
            {copied ? 'Copied' : 'Copy Record'}
          </button>

          <button
            type="button"
            disabled={!report}
            onClick={() =>
              downloadReport(
                format === 'markdown'
                  ? 'cloakline-sanitization-record.md'
                  : 'cloakline-sanitization-record.json',
                certificateText,
                format === 'markdown' ? 'text/markdown' : 'application/json',
              )
            }
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            Download
          </button>
        </div>
      </div>

      {/* Scope & Evidence Handling Notice */}
      <div
        data-testid="audit-scope-notice"
        className="flex items-start gap-3 px-4 py-3 bg-slate-100/90 border border-slate-200 rounded-xl text-xs text-slate-700"
      >
        <Info className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" aria-hidden="true" />
        <p className="leading-relaxed">
          <span className="font-semibold text-slate-900">Evidence Scope Notice:</span>{' '}
          This sanitization record documents detection rules applied and non-reversible processing evidence for data handling. Generating this record does not certify GDPR, SOC 2, PCI-DSS, or HIPAA compliance, nor does it prove that sharing the original input was authorized.
        </p>
      </div>

      {/* Compliance Framework Mapping Table */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">
            Control Mapping (Reference Only — Not a Compliance Certification)
          </h3>
          <p className="text-xs text-slate-500">
            Reference counts mapping active Workbench detections to common privacy and security controls.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th scope="col" className="py-2.5 px-5 whitespace-nowrap">
                  Framework
                </th>
                <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                  Control Clause
                </th>
                <th scope="col" className="py-2.5 px-4">
                  Protection Applied
                </th>
                <th scope="col" className="py-2.5 px-5 text-right whitespace-nowrap">
                  Matches Scrubbed
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {FRAMEWORK_CONTROLS.map((fw) => {
                const count = result.stats.byFramework[fw.id];
                return (
                  <tr key={fw.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-5 font-semibold text-slate-900 whitespace-nowrap">
                      {fw.id}
                    </td>
                    <td className="py-3 px-4 font-medium text-slate-700 whitespace-nowrap">
                      {fw.clause}
                    </td>
                    <td className="py-3 px-4 text-slate-600 max-w-md">{fw.requirement}</td>
                    <td className="py-3 px-5 text-right font-mono tabular-nums whitespace-nowrap">
                      <span className={count > 0 ? 'font-semibold text-blue-700' : 'text-slate-400'}>
                        {count}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Two-Column Record Preview & Salted SHA-256 Fingerprints */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <section className="xl:col-span-7 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              Exportable Record Preview ({format === 'markdown' ? 'Markdown' : 'JSON'})
            </h3>
            <span className="text-xs text-emerald-700 font-medium whitespace-nowrap">
              Zero raw secrets · Full 256-bit salted SHA-256
            </span>
          </div>
          <pre
            data-testid="audit-certificate-preview"
            className="flex-1 p-5 text-[12px] leading-relaxed font-mono text-slate-800 bg-slate-50/50 overflow-auto max-h-[420px] whitespace-pre-wrap break-words"
          >
            {certificateText}
          </pre>
        </section>

        <section className="xl:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-200">
            <h3 className="text-sm font-semibold text-slate-900">
              Full 256-Bit Salted SHA-256 Fingerprints
            </h3>
            <p className="text-xs text-slate-500">
              64-hex-character SHA-256 digests computed with a 256-bit random salt discarded immediately after generation to prevent brute-force reversal or cross-report correlation.
            </p>
          </div>
          {!report || report.entities.length === 0 ? (
            <div className="flex-1 flex items-center justify-center p-8 text-center text-xs text-slate-500">
              {result.vault.length === 0
                ? 'No sensitive entities found in current Workbench input.'
                : 'Computing cryptographic fingerprints...'}
            </div>
          ) : (
            <div className="overflow-auto max-h-[420px]">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                    <th scope="col" className="py-2 px-4 whitespace-nowrap">
                      Token
                    </th>
                    <th scope="col" className="py-2 px-4 whitespace-nowrap">
                      Salted SHA-256
                    </th>
                    <th scope="col" className="py-2 px-4 text-right whitespace-nowrap">
                      Hits
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {report.entities.map((entity) => (
                    <tr key={entity.token}>
                      <td className="py-2 px-4 font-mono font-medium text-slate-900 whitespace-nowrap">
                        {entity.token}
                      </td>
                      <td
                        data-testid="audit-fingerprint-cell"
                        className="py-2 px-4 font-mono text-slate-500 whitespace-nowrap"
                        title={entity.fingerprint}
                      >
                        {entity.fingerprint.slice(0, 22)}…
                      </td>
                      <td className="py-2 px-4 text-right font-mono tabular-nums text-slate-700 whitespace-nowrap">
                        {entity.occurrences}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
