/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  Copy,
  FileCheck2,
  FileSpreadsheet,
  GitBranch,
  Menu,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  BUILT_IN_RULES,
  CustomRuleDefinition,
  RedactionMode,
  RedactionResult,
  redactText,
  validateCustomRegex,
} from './core/cloakline';
import { SAMPLE_PRESETS, SamplePreset } from './core/samples';
import { WorkbenchView } from './components/WorkbenchView';
import { CsvScrubberView } from './components/CsvScrubberView';
import { ImportedPolicyPayload, PolicyStudioView } from './components/PolicyStudioView';
import { AuditReportView } from './components/AuditReportView';
import { CodexOssKitView } from './components/CodexOssKitView';

type NavSection = 'workbench' | 'csv' | 'policy' | 'audit' | 'oss';

interface PersistedPolicy {
  disabledRuleIds: string[];
  customRules: CustomRuleDefinition[];
  entropyThreshold: number;
  allowlistText: string;
}

const STORAGE_KEY = 'cloakline.policy.v1';

const DEFAULT_POLICY: PersistedPolicy = {
  disabledRuleIds: [],
  customRules: [],
  entropyThreshold: 3.6,
  allowlistText: '',
};

function loadPersistedPolicy(): PersistedPolicy {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_POLICY;
    const parsed = JSON.parse(raw) as Partial<PersistedPolicy>;
    const safeCustomRules = Array.isArray(parsed.customRules)
      ? parsed.customRules.filter(
          (r): r is CustomRuleDefinition =>
            Boolean(r) &&
            typeof r === 'object' &&
            typeof r.id === 'string' &&
            typeof r.name === 'string' &&
            typeof r.tokenPrefix === 'string' &&
            typeof r.patternSource === 'string' &&
            validateCustomRegex(r.patternSource).valid,
        )
      : [];
    const rawEntropy = typeof parsed.entropyThreshold === 'number' ? parsed.entropyThreshold : 3.6;
    const clampedEntropy = Math.min(4.8, Math.max(3.0, rawEntropy));
    return {
      disabledRuleIds: Array.isArray(parsed.disabledRuleIds)
        ? parsed.disabledRuleIds.filter((id): id is string => typeof id === 'string')
        : [],
      customRules: safeCustomRules,
      entropyThreshold: clampedEntropy,
      allowlistText: typeof parsed.allowlistText === 'string' ? parsed.allowlistText : '',
    };
  } catch {
    return DEFAULT_POLICY;
  }
}

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  breadcrumb: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: 'workbench',
    label: 'Redaction Workbench',
    breadcrumb: 'Redaction Workbench',
    icon: ShieldCheck,
  },
  {
    id: 'csv',
    label: 'CSV File Scrubber',
    breadcrumb: 'CSV File Scrubber',
    icon: FileSpreadsheet,
  },
  {
    id: 'policy',
    label: 'Rules & Policy',
    breadcrumb: 'Rules & Policy',
    icon: SlidersHorizontal,
  },
  {
    id: 'audit',
    label: 'Compliance Audit',
    breadcrumb: 'Compliance Audit',
    icon: FileCheck2,
  },
  {
    id: 'oss',
    label: 'OSS & Codex Kit',
    breadcrumb: 'OSS & Codex Grant Kit',
    icon: GitBranch,
  },
];

export default function App() {
  const [activeNav, setActiveNav] = useState<NavSection>('workbench');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [activePresetId, setActivePresetId] = useState<string>(SAMPLE_PRESETS[0].id);
  const [rawInput, setRawInput] = useState<string>(SAMPLE_PRESETS[0].content);
  const [restoreInput, setRestoreInput] = useState<string>(SAMPLE_PRESETS[0].sampleAiReply);
  const [mode, setMode] = useState<RedactionMode>('token');

  const [policy, setPolicy] = useState<PersistedPolicy>(loadPersistedPolicy);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [headerCopied, setHeaderCopied] = useState(false);

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [activeNav]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(policy));
    } catch {
      // Ignore storage quota errors
    }
  }, [policy]);

  const allowlist = useMemo(
    () =>
      policy.allowlistText
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean),
    [policy.allowlistText],
  );

  const activeRuleIds = useMemo(() => {
    const disabledSet = new Set(policy.disabledRuleIds);
    return [
      ...BUILT_IN_RULES.filter((r) => r.enabled && !disabledSet.has(r.id)).map((r) => r.id),
      ...policy.customRules.filter((r) => r.enabled).map((r) => r.id),
    ];
  }, [policy.disabledRuleIds, policy.customRules]);

  const { redactionResult, inputLimitError } = useMemo((): {
    redactionResult: RedactionResult;
    inputLimitError: string | null;
  } => {
    try {
      return {
        redactionResult: redactText(rawInput, {
          mode,
          disabledRuleIds: policy.disabledRuleIds,
          customRules: policy.customRules,
          entropyThreshold: policy.entropyThreshold,
          allowlist,
        }),
        inputLimitError: null,
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Input exceeded processing safety limits.';
      return {
        redactionResult: redactText('', { mode }),
        inputLimitError: msg,
      };
    }
  }, [rawInput, mode, policy.disabledRuleIds, policy.customRules, policy.entropyThreshold, allowlist]);

  const triggerToast = (message: string) => {
    setToastMessage(message);
    window.setTimeout(() => {
      setToastMessage((prev) => (prev === message ? null : prev));
    }, 2400);
  };

  const handleSelectPreset = (preset: SamplePreset) => {
    setActivePresetId(preset.id);
    setRawInput(preset.content);
    setRestoreInput(preset.sampleAiReply);
  };

  const handleToggleBuiltInRule = (ruleId: string) => {
    setPolicy((prev) => {
      const exists = prev.disabledRuleIds.includes(ruleId);
      return {
        ...prev,
        disabledRuleIds: exists
          ? prev.disabledRuleIds.filter((id) => id !== ruleId)
          : [...prev.disabledRuleIds, ruleId],
      };
    });
  };

  const handleAddCustomRule = (rule: CustomRuleDefinition) => {
    setPolicy((prev) => ({
      ...prev,
      customRules: [rule, ...prev.customRules],
    }));
    triggerToast(`Custom rule "${rule.name}" added`);
  };

  const handleToggleCustomRule = (ruleId: string) => {
    setPolicy((prev) => ({
      ...prev,
      customRules: prev.customRules.map((r) =>
        r.id === ruleId ? { ...r, enabled: !r.enabled } : r,
      ),
    }));
  };

  const handleDeleteCustomRule = (ruleId: string) => {
    setPolicy((prev) => ({
      ...prev,
      customRules: prev.customRules.filter((r) => r.id !== ruleId),
    }));
    triggerToast('Custom rule deleted');
  };

  const handleImportPolicy = (imported: ImportedPolicyPayload) => {
    setPolicy({
      disabledRuleIds: imported.disabledRuleIds,
      customRules: imported.customRules,
      entropyThreshold: imported.entropyThreshold,
      allowlistText: imported.allowlistText,
    });
    triggerToast('Detection policy imported from cloakline.config.json');
  };

  const handleResetPolicy = () => {
    setPolicy(DEFAULT_POLICY);
    triggerToast('Detection policy reset to defaults');
  };

  const handleHeaderPrimaryAction = async () => {
    try {
      await navigator.clipboard.writeText(redactionResult.redactedText);
    } catch {
      // Fallback
    }
    setHeaderCopied(true);
    triggerToast('Scrubbed output copied to clipboard');
    window.setTimeout(() => setHeaderCopied(false), 1800);
  };

  const activeNavMeta = NAV_ITEMS.find((item) => item.id === activeNav) ?? NAV_ITEMS[0];
  const activePresetMeta =
    SAMPLE_PRESETS.find((p) => p.id === activePresetId)?.label ?? 'Custom Input';

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Desktop Sidebar Navigation (248px workspace canvas) */}
      <aside className="hidden lg:flex lg:flex-col w-[248px] shrink-0 bg-white border-r border-slate-200 sticky top-0 h-screen">
        <div className="h-14 px-5 flex items-center border-b border-slate-200">
          <a
            href="#workbench"
            onClick={(e) => {
              e.preventDefault();
              setActiveNav('workbench');
            }}
            className="inline-flex items-center gap-2.5 text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            <img
              src="/src/assets/images/cloakline_logo_icon_1797188811999.jpg"
              alt="Cloakline logo"
              referrerPolicy="no-referrer"
              className="w-7 h-7 rounded-md object-contain bg-white border border-slate-200/80 shrink-0"
            />
            <span>Cloakline</span>
          </a>
        </div>

        <nav aria-label="Primary workspace navigation" className="flex-1 p-3 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveNav(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`w-full flex items-center gap-2.5 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  isActive
                    ? 'bg-blue-50 text-blue-800'
                    : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                }`}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-700' : 'text-slate-400'}`}
                />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <p className="font-medium text-slate-700">100% Local Execution</p>
          <p className="leading-relaxed">
            Zero network calls. Secrets and PII never leave your browser memory.
          </p>
          <p className="pt-1 text-[11px] text-slate-400">MIT Open Source</p>
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-40 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-900/35"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-50 w-64 max-w-[82vw] bg-white h-full border-r border-slate-200 flex flex-col">
            <div className="h-14 px-5 flex items-center justify-between border-b border-slate-200">
              <span className="inline-flex items-center gap-2.5 text-base font-bold tracking-tight text-slate-900">
                <img
                  src="/src/assets/images/cloakline_logo_icon_1797188811999.jpg"
                  alt="Cloakline logo"
                  referrerPolicy="no-referrer"
                  className="w-6 h-6 rounded-md object-contain bg-white border border-slate-200/80 shrink-0"
                />
                <span>Cloakline</span>
              </span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="p-2 text-slate-500 hover:text-slate-900 rounded-lg cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <nav aria-label="Mobile workspace navigation" className="flex-1 p-3 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const isActive = activeNav === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveNav(item.id);
                      setMobileMenuOpen(false);
                    }}
                    aria-current={isActive ? 'page' : undefined}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      isActive
                        ? 'bg-blue-50 text-blue-800'
                        : 'text-slate-600 hover:bg-slate-50 hover:text-slate-900'
                    }`}
                  >
                    <Icon
                      className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-700' : 'text-slate-400'}`}
                    />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Workspace Viewport */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar Contract: Breadcrumb on left, 1 primary action on right */}
        <header className="h-14 px-4 sm:px-6 lg:px-8 bg-white border-b border-slate-200 flex items-center justify-between gap-4 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-2 text-slate-600 hover:text-slate-900 rounded-lg cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="font-semibold text-slate-900 lg:hidden whitespace-nowrap">
                Cloakline
              </span>
              <span className="hidden lg:inline text-slate-400 whitespace-nowrap">Cloakline</span>
              <span className="text-slate-300" aria-hidden="true">
                /
              </span>
              <h1 className="font-semibold text-slate-900 truncate">
                {activeNavMeta.breadcrumb}
              </h1>
            </div>
          </div>

          <div className="flex items-center shrink-0">
            {activeNav === 'workbench' ? (
              <button
                type="button"
                onClick={handleHeaderPrimaryAction}
                disabled={!rawInput.trim()}
                className="inline-flex items-center gap-1.5 h-9 px-4 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 disabled:opacity-40 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {headerCopied ? (
                  <Check className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                {headerCopied ? 'Copied' : 'Copy Safe Output'}
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setActiveNav('workbench')}
                className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Open Workbench
              </button>
            )}
          </div>
        </header>

        {/* Main Scrollable Content */}
        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 max-w-[1440px] w-full mx-auto">
          {activeNav === 'workbench' && (
            <WorkbenchView
              rawInput={rawInput}
              onRawInputChange={setRawInput}
              mode={mode}
              onModeChange={setMode}
              result={redactionResult}
              inputLimitError={inputLimitError}
              activePresetId={activePresetId}
              onSelectPreset={handleSelectPreset}
              restoreInput={restoreInput}
              onRestoreInputChange={setRestoreInput}
              onCopySuccess={triggerToast}
            />
          )}

          {activeNav === 'csv' && (
            <CsvScrubberView
              mode={mode}
              disabledRuleIds={policy.disabledRuleIds}
              customRules={policy.customRules}
              entropyThreshold={policy.entropyThreshold}
              allowlist={allowlist}
              onCopySuccess={triggerToast}
            />
          )}

          {activeNav === 'policy' && (
            <PolicyStudioView
              disabledRuleIds={policy.disabledRuleIds}
              onToggleBuiltInRule={handleToggleBuiltInRule}
              customRules={policy.customRules}
              onAddCustomRule={handleAddCustomRule}
              onToggleCustomRule={handleToggleCustomRule}
              onDeleteCustomRule={handleDeleteCustomRule}
              entropyThreshold={policy.entropyThreshold}
              onEntropyThresholdChange={(val) =>
                setPolicy((prev) => ({ ...prev, entropyThreshold: val }))
              }
              allowlistText={policy.allowlistText}
              onAllowlistTextChange={(val) =>
                setPolicy((prev) => ({ ...prev, allowlistText: val }))
              }
              onImportPolicy={handleImportPolicy}
              onResetDefaults={handleResetPolicy}
            />
          )}

          {activeNav === 'audit' && (
            <AuditReportView
              result={redactionResult}
              sourceLabel={activePresetMeta}
              activeRuleIds={activeRuleIds}
              onCopySuccess={triggerToast}
            />
          )}

          {activeNav === 'oss' && <CodexOssKitView onCopySuccess={triggerToast} />}
        </main>

        {/* Quiet Non-Intrusive Toast Notification */}
        {toastMessage && (
          <div
            role="status"
            aria-live="polite"
            className="fixed bottom-5 right-5 z-50 px-4 py-2.5 text-xs font-medium text-white bg-slate-900 rounded-lg shadow-md"
          >
            {toastMessage}
          </div>
        )}
      </div>
    </div>
  );
}
