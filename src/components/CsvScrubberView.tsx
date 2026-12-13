import React, { useMemo, useRef, useState } from 'react';
import { Check, Copy, Download, FileSpreadsheet, RotateCcw, Trash2 } from 'lucide-react';
import {
  CustomRuleDefinition,
  RedactionMode,
  Severity,
  scrubCsv,
} from '../core/cloakline';
import { SAMPLE_CSV_DATASET } from '../core/samples';

interface CsvScrubberViewProps {
  mode: RedactionMode;
  disabledRuleIds: string[];
  customRules: CustomRuleDefinition[];
  entropyThreshold: number;
  allowlist: string[];
  onCopySuccess: (label: string) => void;
}

const SEVERITY_TEXT: Record<Severity, string> = {
  critical: 'text-red-700 font-semibold',
  high: 'text-amber-700 font-semibold',
  standard: 'text-sky-700 font-medium',
};

function downloadBlob(filename: string, content: string, mimeType: string) {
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

export const CsvScrubberView: React.FC<CsvScrubberViewProps> = ({
  mode,
  disabledRuleIds,
  customRules,
  entropyThreshold,
  allowlist,
  onCopySuccess,
}) => {
  const [csvInput, setCsvInput] = useState<string>(SAMPLE_CSV_DATASET);
  const [fileName, setFileName] = useState<string>('customer_billing_export.csv');
  const [previewMode, setPreviewMode] = useState<'scrubbed' | 'original'>('scrubbed');
  const [copied, setCopied] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const { scrubbed, csvError } = useMemo(() => {
    try {
      return {
        scrubbed: scrubCsv(csvInput, {
          mode,
          disabledRuleIds,
          customRules,
          entropyThreshold,
          allowlist,
        }),
        csvError: null as string | null,
      };
    } catch (err) {
      return {
        scrubbed: scrubCsv('', { mode }),
        csvError: err instanceof Error ? err.message : 'CSV exceeded safety limits.',
      };
    }
  }, [csvInput, mode, disabledRuleIds, customRules, entropyThreshold, allowlist]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setCsvInput(reader.result);
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const handleCopyCsv = async () => {
    try {
      await navigator.clipboard.writeText(scrubbed.scrubbedCsv);
    } catch {
      // Ignore clipboard permission fallback
    }
    setCopied(true);
    onCopySuccess('Scrubbed CSV copied to clipboard');
    window.setTimeout(() => setCopied(false), 1800);
  };

  const exposedColumnsCount = scrubbed.columnSummaries.filter((c) => c.findingsCount > 0).length;

  return (
    <div className="space-y-6">
      {csvError && (
        <div
          role="alert"
          className="px-4 py-3 text-xs font-medium text-red-800 bg-red-50 border border-red-200 rounded-xl"
        >
          CSV processing stopped: {csvError}
        </div>
      )}

      {/* Top Summary Strip */}
      <section
        aria-label="CSV scrubbing summary"
        className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-xl divide-y lg:divide-y-0 lg:divide-x divide-slate-200"
      >
        <div className="px-5 py-4">
          <p className="text-xs font-medium text-slate-500">Rows Processed</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {scrubbed.originalRows.length}
          </p>
          <p className="mt-0.5 text-xs text-slate-500 truncate">{fileName}</p>
        </div>

        <div className="px-5 py-4">
          <p className="text-xs font-medium text-slate-500">Columns with PII / Secrets</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {exposedColumnsCount} / {scrubbed.headers.length}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">Automatic column-level profiling</p>
        </div>

        <div className="px-5 py-4">
          <p className="text-xs font-medium text-slate-500">Cells Sanitized</p>
          <p
            data-testid="csv-cells-scrubbed"
            className="mt-1 text-2xl font-semibold text-blue-700 font-mono tabular-nums"
          >
            {scrubbed.totalCellsScrubbed}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">
            <span className="font-mono tabular-nums">{scrubbed.totalFindings}</span> total matches
          </p>
        </div>

        <div className="px-5 py-4">
          <p className="text-xs font-medium text-slate-500">Cross-Row Unique Entities</p>
          <p className="mt-1 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {scrubbed.vault.length}
          </p>
          <p className="mt-0.5 text-xs text-slate-500">Consistent join keys preserved</p>
        </div>
      </section>

      {/* Toolbar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <input
            ref={fileRef}
            type="file"
            accept=".csv,text/csv"
            onChange={handleFileChange}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" aria-hidden="true" />
            Upload CSV File
          </button>

          <button
            type="button"
            onClick={() => {
              setCsvInput(SAMPLE_CSV_DATASET);
              setFileName('customer_billing_export.csv');
            }}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            Load Sample Export
          </button>

          <button
            type="button"
            onClick={() => {
              setCsvInput('');
              setFileName('No file loaded');
            }}
            className="inline-flex items-center gap-1.5 h-9 px-3 text-xs font-medium text-slate-600 bg-white border border-slate-200 rounded-lg hover:text-red-700 hover:border-red-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            Clear
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={scrubbed.headers.length === 0}
            onClick={handleCopyCsv}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
            ) : (
              <Copy className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            )}
            {copied ? 'Copied' : 'Copy CSV'}
          </button>

          <button
            type="button"
            disabled={scrubbed.headers.length === 0}
            onClick={() =>
              downloadBlob(
                fileName.replace(/\.csv$/i, '') + '.scrubbed.csv',
                scrubbed.scrubbedCsv,
                'text/csv;charset=utf-8',
              )
            }
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            Download Scrubbed CSV
          </button>
        </div>
      </div>

      {scrubbed.headers.length === 0 ? (
        <div className="bg-white border border-slate-200 rounded-xl px-6 py-16 text-center">
          <p className="text-sm font-semibold text-slate-800">No CSV dataset loaded</p>
          <p className="mt-1 text-xs text-slate-500 max-w-md mx-auto">
            Upload a customer export, CRM dump, or billing spreadsheet to automatically detect PII columns and export a clean CSV while keeping cross-row join keys intact.
          </p>
          <button
            type="button"
            onClick={() => {
              setCsvInput(SAMPLE_CSV_DATASET);
              setFileName('customer_billing_export.csv');
            }}
            className="mt-4 px-4 py-2 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors cursor-pointer"
          >
            Load Sample Customer CSV
          </button>
        </div>
      ) : (
        <>
          {/* Column Risk Profile Table */}
          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200">
              <h2 className="text-sm font-semibold text-slate-900">Column Exposure Profile</h2>
              <p className="text-xs text-slate-500">
                Identifies which spreadsheet columns contain personal identifiers, financial numbers, or leaked API keys.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                    <th scope="col" className="py-2.5 px-5 whitespace-nowrap">
                      Column Header
                    </th>
                    <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                      Risk Status
                    </th>
                    <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                      Detectors Triggered
                    </th>
                    <th scope="col" className="py-2.5 px-5 text-right whitespace-nowrap">
                      Matches
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {scrubbed.columnSummaries.map((col) => (
                    <tr key={col.index} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-5 font-mono font-medium text-slate-900 whitespace-nowrap">
                        {col.header}
                      </td>
                      <td className="py-2.5 px-4 whitespace-nowrap">
                        {col.highestSeverity ? (
                          <span className={SEVERITY_TEXT[col.highestSeverity]}>
                            {col.highestSeverity === 'critical'
                              ? 'Critical Secret'
                              : col.highestSeverity === 'high'
                                ? 'High-Sensitivity PII'
                                : 'Standard PII'}
                          </span>
                        ) : (
                          <span className="text-emerald-700 font-medium">Clean</span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-slate-600">
                        {col.detectedRules.length > 0 ? col.detectedRules.join(' · ') : 'None'}
                      </td>
                      <td className="py-2.5 px-5 text-right font-mono tabular-nums text-slate-800 whitespace-nowrap">
                        {col.findingsCount}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {/* Table Preview */}
          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Table Data Preview</h2>
                <p className="text-xs text-slate-500">
                  Duplicate emails or IBANs across rows share identical tokens for joins. Dangerous spreadsheet formula prefixes (=, +, -, @) are neutralized automatically on copy and download.
                </p>
              </div>
              <div className="inline-flex items-center p-0.5 bg-slate-100 rounded-lg border border-slate-200/80">
                <button
                  type="button"
                  onClick={() => setPreviewMode('scrubbed')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    previewMode === 'scrubbed'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Scrubbed Output
                </button>
                <button
                  type="button"
                  onClick={() => setPreviewMode('original')}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    previewMode === 'original'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Original Source
                </button>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                    {scrubbed.headers.map((header, idx) => (
                      <th key={idx} scope="col" className="py-2.5 px-4 font-mono whitespace-nowrap">
                        {header}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {(previewMode === 'scrubbed' ? scrubbed.scrubbedRows : scrubbed.originalRows).map(
                    (row, rIdx) => (
                      <tr key={rIdx} className="hover:bg-slate-50/60">
                        {scrubbed.headers.map((_, cIdx) => {
                          const cellValue = row[cIdx] ?? '';
                          const changed =
                            scrubbed.scrubbedRows[rIdx]?.[cIdx] !==
                            scrubbed.originalRows[rIdx]?.[cIdx];
                          return (
                            <td
                              key={cIdx}
                              className={`py-2.5 px-4 font-mono max-w-[260px] truncate ${
                                previewMode === 'scrubbed' && changed
                                  ? 'text-blue-800 bg-blue-50/50 font-medium'
                                  : 'text-slate-700'
                              }`}
                              title={cellValue}
                            >
                              {cellValue}
                            </td>
                          );
                        })}
                      </tr>
                    ),
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </div>
  );
};
