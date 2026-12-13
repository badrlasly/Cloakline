import React, { useMemo, useRef, useState } from 'react';
import { Download, Plus, RotateCcw, Search, Trash2, Upload } from 'lucide-react';
import {
  BUILT_IN_RULES,
  CustomRuleDefinition,
  RuleCategory,
  Severity,
  validateCustomRegex,
} from '../core/cloakline';

export interface ImportedPolicyPayload {
  entropyThreshold: number;
  disabledRuleIds: string[];
  allowlistText: string;
  customRules: CustomRuleDefinition[];
}

interface PolicyStudioViewProps {
  disabledRuleIds: string[];
  onToggleBuiltInRule: (ruleId: string) => void;
  customRules: CustomRuleDefinition[];
  onAddCustomRule: (rule: CustomRuleDefinition) => void;
  onToggleCustomRule: (ruleId: string) => void;
  onDeleteCustomRule: (ruleId: string) => void;
  entropyThreshold: number;
  onEntropyThresholdChange: (value: number) => void;
  allowlistText: string;
  onAllowlistTextChange: (value: string) => void;
  onImportPolicy: (policy: ImportedPolicyPayload) => void;
  onResetDefaults: () => void;
}

const CATEGORY_LABELS: Record<'all' | RuleCategory, string> = {
  all: 'All Rules',
  secrets: 'Secrets',
  financial: 'Financial',
  identity: 'Identity',
  network: 'Network',
  custom: 'Custom',
};

const SEVERITY_TEXT: Record<Severity, string> = {
  critical: 'text-red-700 font-semibold',
  high: 'text-amber-700 font-semibold',
  standard: 'text-sky-700 font-medium',
};

function downloadConfigJson(payload: unknown) {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'cloakline.config.json';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const PolicyStudioView: React.FC<PolicyStudioViewProps> = ({
  disabledRuleIds,
  onToggleBuiltInRule,
  customRules,
  onAddCustomRule,
  onToggleCustomRule,
  onDeleteCustomRule,
  entropyThreshold,
  onEntropyThresholdChange,
  allowlistText,
  onAllowlistTextChange,
  onImportPolicy,
  onResetDefaults,
}) => {
  const [categoryFilter, setCategoryFilter] = useState<'all' | RuleCategory>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [importError, setImportError] = useState<string | null>(null);
  const policyImportInputRef = useRef<HTMLInputElement>(null);

  // Custom rule creation form state
  const [ruleName, setRuleName] = useState('');
  const [tokenPrefix, setTokenPrefix] = useState('');
  const [patternSource, setPatternSource] = useState('');
  const [ruleSeverity, setRuleSeverity] = useState<Severity>('high');
  const [ruleDescription, setRuleDescription] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const disabledSet = useMemo(() => new Set(disabledRuleIds), [disabledRuleIds]);

  const combinedRules = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const builtIns = BUILT_IN_RULES.map((r) => ({
      id: r.id,
      name: r.name,
      tokenPrefix: r.tokenPrefix,
      category: r.category,
      severity: r.severity,
      frameworks: r.frameworks,
      description: r.description,
      enabled: !disabledSet.has(r.id),
      builtIn: true,
      patternSource: r.patternSource,
    }));

    const customs = customRules.map((cr) => ({
      id: cr.id,
      name: cr.name,
      tokenPrefix: cr.tokenPrefix,
      category: 'custom' as RuleCategory,
      severity: cr.severity,
      frameworks: ['SOC2', 'GDPR'] as const,
      description: cr.description || 'User-defined custom regular expression rule.',
      enabled: cr.enabled,
      builtIn: false,
      patternSource: cr.patternSource,
    }));

    return [...customs, ...builtIns].filter((r) => {
      if (categoryFilter !== 'all' && r.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.tokenPrefix.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q)
      );
    });
  }, [disabledSet, customRules, categoryFilter, searchQuery]);

  const handleCreateCustomRule = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = ruleName.trim();
    const trimmedPrefix = tokenPrefix
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9_]/g, '_');

    if (!trimmedName) {
      setFormError('Rule name is required.');
      return;
    }
    if (!trimmedPrefix) {
      setFormError('Token prefix is required (e.g. INVOICE or CUST_ID).');
      return;
    }
    const validation = validateCustomRegex(patternSource);
    if (!validation.valid) {
      setFormError(validation.error ?? 'Invalid regular expression.');
      return;
    }

    onAddCustomRule({
      id: `custom_${Date.now()}`,
      name: trimmedName,
      tokenPrefix: trimmedPrefix,
      severity: ruleSeverity,
      patternSource: patternSource.trim(),
      description: ruleDescription.trim() || `Custom pattern for ${trimmedName}`,
      enabled: true,
    });

    setRuleName('');
    setTokenPrefix('');
    setPatternSource('');
    setRuleDescription('');
    setFormError(null);
  };

  const handleExportPolicy = () => {
    downloadConfigJson({
      schema: 'cloakline.policy.v1',
      entropyThreshold,
      disabledRuleIds,
      allowlist: allowlistText
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean),
      customRules,
    });
  };

  const handleImportPolicyFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setImportError(null);

    const reader = new FileReader();
    reader.onload = () => {
      try {
        if (typeof reader.result !== 'string') {
          throw new Error('Unable to read policy file.');
        }
        const parsed = JSON.parse(reader.result) as {
          entropyThreshold?: unknown;
          disabledRuleIds?: unknown;
          allowlist?: unknown;
          customRules?: unknown;
        };
        if (!parsed || typeof parsed !== 'object') {
          throw new Error('Policy file must contain a JSON object.');
        }

        const nextEntropy =
          typeof parsed.entropyThreshold === 'number' &&
          parsed.entropyThreshold >= 3.0 &&
          parsed.entropyThreshold <= 4.8
            ? parsed.entropyThreshold
            : 3.6;

        const nextDisabled = Array.isArray(parsed.disabledRuleIds)
          ? parsed.disabledRuleIds.filter((id): id is string => typeof id === 'string')
          : [];

        const nextAllowlistText = Array.isArray(parsed.allowlist)
          ? parsed.allowlist
              .filter((item): item is string => typeof item === 'string')
              .join('\n')
          : '';

        const nextCustomRules: CustomRuleDefinition[] = [];
        if (Array.isArray(parsed.customRules)) {
          for (const candidate of parsed.customRules) {
            if (
              candidate &&
              typeof candidate === 'object' &&
              typeof (candidate as CustomRuleDefinition).name === 'string' &&
              typeof (candidate as CustomRuleDefinition).tokenPrefix === 'string' &&
              typeof (candidate as CustomRuleDefinition).patternSource === 'string' &&
              validateCustomRegex((candidate as CustomRuleDefinition).patternSource).valid
            ) {
              const cr = candidate as CustomRuleDefinition;
              const sev: Severity =
                cr.severity === 'critical' || cr.severity === 'high' || cr.severity === 'standard'
                  ? cr.severity
                  : 'high';
              nextCustomRules.push({
                id: typeof cr.id === 'string' && cr.id ? cr.id : `custom_${Date.now()}_${nextCustomRules.length}`,
                name: cr.name.trim(),
                tokenPrefix: cr.tokenPrefix.trim().toUpperCase().replace(/[^A-Z0-9_]/g, '_') || 'CUSTOM',
                severity: sev,
                patternSource: cr.patternSource.trim(),
                description: typeof cr.description === 'string' ? cr.description : '',
                enabled: typeof cr.enabled === 'boolean' ? cr.enabled : true,
              });
            }
          }
        }

        onImportPolicy({
          entropyThreshold: nextEntropy,
          disabledRuleIds: nextDisabled,
          allowlistText: nextAllowlistText,
          customRules: nextCustomRules,
        });
      } catch (err) {
        setImportError(
          err instanceof Error ? err.message : 'Invalid cloakline.config.json format.',
        );
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  };

  const enabledCount =
    BUILT_IN_RULES.length -
    disabledRuleIds.length +
    customRules.filter((r) => r.enabled).length;
  const totalRulesCount = BUILT_IN_RULES.length + customRules.length;

  return (
    <div className="space-y-6">
      {/* Top Action Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">
            Detection Policy & Custom Rules
          </h2>
          <p className="text-xs text-slate-500">
            <span className="font-mono tabular-nums font-medium text-slate-700">
              {enabledCount} / {totalRulesCount}
            </span>{' '}
            detectors active · Import or export{' '}
            <code className="text-slate-700">cloakline.config.json</code> for CLI parity.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <input
            ref={policyImportInputRef}
            type="file"
            accept=".json,application/json"
            onChange={handleImportPolicyFile}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => policyImportInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            Import Policy JSON
          </button>
          <button
            type="button"
            onClick={onResetDefaults}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
            Reset Defaults
          </button>
          <button
            type="button"
            onClick={handleExportPolicy}
            className="inline-flex items-center gap-1.5 h-9 px-3.5 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Export Policy JSON
          </button>
        </div>
      </div>

      {importError && (
        <div
          role="alert"
          className="px-4 py-3 text-xs font-medium text-red-800 bg-red-50 border border-red-200 rounded-xl"
        >
          Policy import failed: {importError}
        </div>
      )}

      {/* Add Custom Rule + Threshold/Allowlist Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        {/* Add Custom Detector Form */}
        <form
          onSubmit={handleCreateCustomRule}
          className="xl:col-span-7 bg-white border border-slate-200 rounded-xl p-5 flex flex-col justify-between space-y-4"
        >
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Add Organization Custom Rule</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Protect internal IDs such as customer numbers, medical record codes, or proprietary tokens.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label
                htmlFor="custom-rule-name"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Rule Name
              </label>
              <input
                id="custom-rule-name"
                type="text"
                value={ruleName}
                onChange={(e) => {
                  setRuleName(e.target.value);
                  setFormError(null);
                }}
                placeholder="e.g. Internal Invoice ID"
                className="w-full h-9 px-3 text-xs text-slate-900 bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
              />
            </div>

            <div>
              <label
                htmlFor="custom-rule-prefix"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Token Prefix
              </label>
              <input
                id="custom-rule-prefix"
                type="text"
                value={tokenPrefix}
                onChange={(e) => {
                  setTokenPrefix(e.target.value);
                  setFormError(null);
                }}
                placeholder="e.g. INVOICE"
                className="w-full h-9 px-3 text-xs font-mono text-slate-900 bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
              />
            </div>

            <div>
              <label
                htmlFor="custom-rule-regex"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Regular Expression Pattern
              </label>
              <input
                id="custom-rule-regex"
                type="text"
                value={patternSource}
                onChange={(e) => {
                  setPatternSource(e.target.value);
                  setFormError(null);
                }}
                placeholder="e.g. INV-[0-9]{6}"
                className="w-full h-9 px-3 text-xs font-mono text-slate-900 bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
              />
            </div>

            <div>
              <label
                htmlFor="custom-rule-severity"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Severity Classification
              </label>
              <select
                id="custom-rule-severity"
                value={ruleSeverity}
                onChange={(e) => setRuleSeverity(e.target.value as Severity)}
                className="w-full h-9 px-3 text-xs text-slate-900 bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
              >
                <option value="critical">Critical Secret</option>
                <option value="high">High-Sensitivity PII</option>
                <option value="standard">Standard Identifier</option>
              </select>
            </div>
          </div>

          <div>
            <label
              htmlFor="custom-rule-desc"
              className="block text-xs font-medium text-slate-700 mb-1"
            >
              Description (Optional)
            </label>
            <input
              id="custom-rule-desc"
              type="text"
              value={ruleDescription}
              onChange={(e) => setRuleDescription(e.target.value)}
              placeholder="Briefly describe what internal data this rule safeguards"
              className="w-full h-9 px-3 text-xs text-slate-900 bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
            />
          </div>

          {formError && (
            <p role="alert" className="text-xs font-medium text-red-700">
              {formError}
            </p>
          )}

          <div className="flex items-center justify-between pt-1">
            <span className="text-xs text-slate-500">
              Validates regex syntax and blocks zero-length infinite matches.
            </span>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 h-9 px-4 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" aria-hidden="true" />
              Add Custom Rule
            </button>
          </div>
        </form>

        {/* Entropy & Allowlist Calibration */}
        <div className="xl:col-span-5 bg-white border border-slate-200 rounded-xl p-5 flex flex-col justify-between space-y-5">
          <div>
            <div className="flex items-center justify-between">
              <label
                htmlFor="entropy-slider"
                className="text-sm font-semibold text-slate-900"
              >
                Shannon Entropy Threshold
              </label>
              <span className="text-xs font-mono tabular-nums font-semibold text-blue-700">
                {entropyThreshold.toFixed(1)} bits/char
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              Controls sensitivity for generic <code>.env</code> and JSON secret assignments. Higher values reduce false positives on simple words.
            </p>
            <input
              id="entropy-slider"
              type="range"
              min={3.0}
              max={4.8}
              step={0.1}
              value={entropyThreshold}
              onChange={(e) => onEntropyThresholdChange(Number(e.target.value))}
              className="w-full mt-3 accent-blue-700 cursor-pointer"
            />
            <div className="flex justify-between text-[11px] text-slate-500 font-mono tabular-nums mt-1">
              <span>3.0 (Strict)</span>
              <span>3.6 (Balanced)</span>
              <span>4.8 (High Randomness)</span>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 flex-1 flex flex-col">
            <label
              htmlFor="allowlist-textarea"
              className="text-sm font-semibold text-slate-900"
            >
              Exact-Match Allowlist
            </label>
            <p className="text-xs text-slate-500 mt-0.5 mb-2">
              One exact value per line to leave unredacted (e.g. public support emails or documentation domains).
            </p>
            <textarea
              id="allowlist-textarea"
              value={allowlistText}
              onChange={(e) => onAllowlistTextChange(e.target.value)}
              rows={4}
              placeholder="support@example.com&#10;192.0.2.1"
              className="w-full flex-1 p-3 text-xs font-mono text-slate-800 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
            />
          </div>
        </div>
      </div>

      {/* Rules Catalog Table */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3 px-5 py-4 border-b border-slate-200">
          <div className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg border border-slate-200/80">
            {(['all', 'secrets', 'financial', 'identity', 'network', 'custom'] as const).map(
              (cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategoryFilter(cat)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    categoryFilter === cat
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {CATEGORY_LABELS[cat]}
                </button>
              ),
            )}
          </div>

          <div className="relative">
            <Search
              className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <label htmlFor="rules-search-input" className="sr-only">
              Search detector rules
            </label>
            <input
              id="rules-search-input"
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search built-in or custom rules..."
              className="h-8 pl-8 pr-3 text-xs text-slate-800 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th scope="col" className="py-2.5 px-5 whitespace-nowrap">
                  Status
                </th>
                <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                  Detector Rule
                </th>
                <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                  Token Format
                </th>
                <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                  Severity
                </th>
                <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                  Frameworks
                </th>
                <th scope="col" className="py-2.5 px-5 text-right whitespace-nowrap">
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {combinedRules.map((rule) => (
                <tr key={rule.id} className="hover:bg-slate-50/70">
                  <td className="py-3 px-5 whitespace-nowrap">
                    <label className="inline-flex items-center gap-2 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        onChange={() =>
                          rule.builtIn
                            ? onToggleBuiltInRule(rule.id)
                            : onToggleCustomRule(rule.id)
                        }
                        aria-label={`Toggle ${rule.name}`}
                        className="w-4 h-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600 cursor-pointer"
                      />
                      <span className={rule.enabled ? 'text-emerald-700 font-medium' : 'text-slate-400'}>
                        {rule.enabled ? 'Active' : 'Off'}
                      </span>
                    </label>
                  </td>
                  <td className="py-3 px-4">
                    <div className="font-medium text-slate-900">{rule.name}</div>
                    <div className="text-slate-500 mt-0.5 max-w-md">{rule.description}</div>
                  </td>
                  <td className="py-3 px-4 font-mono text-slate-700 whitespace-nowrap">
                    &lt;{rule.tokenPrefix}_N&gt;
                  </td>
                  <td className={`py-3 px-4 whitespace-nowrap capitalize ${SEVERITY_TEXT[rule.severity]}`}>
                    {rule.severity}
                  </td>
                  <td className="py-3 px-4 text-slate-500 whitespace-nowrap">
                    {rule.frameworks.join(' · ')}
                  </td>
                  <td className="py-3 px-5 text-right whitespace-nowrap">
                    {rule.builtIn ? (
                      <span className="text-slate-400">Built-in</span>
                    ) : (
                      <button
                        type="button"
                        onClick={() => onDeleteCustomRule(rule.id)}
                        aria-label={`Delete custom rule ${rule.name}`}
                        className="inline-flex items-center gap-1 text-red-600 hover:text-red-800 font-medium cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        Delete
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
