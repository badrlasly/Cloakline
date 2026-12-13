import React, { useState } from 'react';
import { Check, Copy, ExternalLink } from 'lucide-react';

interface CodexOssKitViewProps {
  onCopySuccess: (label: string) => void;
}

const SDK_SNIPPET = `import { redactText, restoreText, scrubCsv } from 'cloakline';

// 1. Scrub logs, JSON, or prompts locally before calling an external API or LLM
const scrubbed = redactText(rawStackTrace, { mode: 'token' });
console.log(scrubbed.redactedText);
// -> "Connection timeout for <EMAIL_1> on <DB_URI_1>"

// 2. Restore original values locally from the external response
const restored = restoreText(aiReplyWithTokens, scrubbed.vault);
console.log(restored.restoredText);`;

const GITHUB_ACTION_SNIPPET = `name: Cloakline CI & Secret Policy Check
on: [pull_request, push]

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - run: npx tsx --test src/core/cloakline.test.ts
      - run: npm run build`;

const LAUNCH_STEPS = [
  {
    id: 'repo',
    title: '1. Publish public GitHub repository under MIT License',
    detail:
      'Push this codebase (including README.md, LICENSE, SECURITY.md, CONTRIBUTING.md, and .github/workflows/ci.yml) to a public GitHub repository under your account.',
  },
  {
    id: 'release',
    title: '2. Cut release v0.1.0 and publish zero-dependency npm package',
    detail:
      'Publish the core engine (src/core/cloakline.ts) to npm so Node, TypeScript, and browser developers can install it immediately with zero transitive dependencies.',
  },
  {
    id: 'tests',
    title: '3. Verify green GitHub Actions CI and unit tests',
    detail:
      'Confirm that the included node:test suite (Luhn, Mod-97 IBAN, Shannon entropy, reversible round-trip, and zero-leak audit assertions) passes publicly on main.',
  },
  {
    id: 'traction',
    title: '4. Share with developer and privacy communities for early usage',
    detail:
      'Post a concise demo on Hacker News (Show HN), r/selfhosted, and dev.to highlighting local reversible redaction before pasting stack traces into AI tools.',
  },
  {
    id: 'apply',
    title: '5. Submit application at openai.com/form/codex-for-oss/',
    detail:
      'Use your verified ChatGPT account email, public GitHub profile, repository URL, and the tailored maintainer justification below.',
  },
];

export const CodexOssKitView: React.FC<CodexOssKitViewProps> = ({ onCopySuccess }) => {
  const [githubHandle, setGithubHandle] = useState('your-github-username');
  const [repoSlug, setRepoSlug] = useState('cloakline');
  const [maintainerRole, setMaintainerRole] = useState(
    'Creator and primary core maintainer with full repository admin and release permissions.',
  );
  const [impactAnswer, setImpactAnswer] = useState(
    'Cloakline fills a daily security gap for developers and small businesses: existing PII tools like Microsoft Presidio require heavy Python/spaCy servers, while Git secret scanners only run at commit time. Cloakline provides a zero-dependency TypeScript core and local web workbench that detects 16+ secret/PII types (using Luhn, ISO 13616 Mod-97, and Shannon entropy checks), replaces them with deterministic reversible tokens (<EMAIL_1>, <DB_URI_1>) before sharing logs, CSVs, or prompts with external tools, and restores original values locally with zero data leaving the device.',
  );
  const [codexUsageAnswer, setCodexUsageAnswer] = useState(
    'I will use Codex and Codex Open Source Fund API credits to automate PR triage, expand language-neutral detector rule packs (regional national IDs, cloud provider tokens, and ReDoS-safe regex fuzzing), maintain strict zero-leak test coverage across edge-case formats (JSON, YAML, CSV, SQL dumps), and use Codex Security to continuously audit the core parser and browser bundle for ReDoS or supply-chain regressions.',
  );
  const [checkedSteps, setCheckedSteps] = useState<Record<string, boolean>>({});
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = async (key: string, text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Ignore fallback
    }
    setCopiedKey(key);
    onCopySuccess(label);
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
  };

  const fullApplicationDraft = [
    `Project Name: Cloakline (MIT Open Source)`,
    `Public GitHub Profile: https://github.com/${githubHandle}`,
    `Public Repository URL: https://github.com/${githubHandle}/${repoSlug}`,
    ``,
    `Maintainer Role & Permissions:`,
    maintainerRole,
    ``,
    `Why This Project Matters to the Open-Source Ecosystem:`,
    impactAnswer,
    ``,
    `How Codex, API Credits, and Codex Security Will Be Used:`,
    codexUsageAnswer,
  ].join('\n');

  const completedSteps = Object.values(checkedSteps).filter(Boolean).length;

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 bg-white border border-slate-200 rounded-xl p-5">
        <div className="max-w-3xl">
          <h2 className="text-base font-semibold text-slate-900">
            Open-Source Release & OpenAI Codex for OSS Application Kit
          </h2>
          <p className="text-xs text-slate-600 mt-1 leading-relaxed">
            Built specifically around the eligibility criteria for{' '}
            <span className="font-mono text-slate-800">openai.com/form/codex-for-oss/</span>:
            a focused, high-leverage MIT open-source developer & business privacy tool with clear maintenance workflows where Codex, API credits, and Codex Security create measurable value.
          </p>
        </div>

        <a
          href="https://openai.com/form/codex-for-oss/"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 h-9 px-4 text-xs font-medium text-white bg-blue-700 rounded-lg hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 self-start sm:self-center"
        >
          Open Program Form
          <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
        </a>
      </div>

      {/* Market Gap Research Matrix */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">
            Verified Ecosystem Gap Analysis (Why Cloakline Wins Adoption)
          </h3>
          <p className="text-xs text-slate-500">
            Comparison against existing open-source tools shows why small teams and developers adopt a zero-dependency reversible sanitizer immediately.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th scope="col" className="py-2.5 px-5 whitespace-nowrap">
                  Tool Category
                </th>
                <th scope="col" className="py-2.5 px-4 whitespace-nowrap">
                  Existing OSS Options
                </th>
                <th scope="col" className="py-2.5 px-4">
                  Unmet Gap for SMBs & Developers
                </th>
                <th scope="col" className="py-2.5 px-5">
                  How Cloakline Solves It
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              <tr>
                <td className="py-3 px-5 font-medium text-slate-900 whitespace-nowrap">
                  PII Anonymization
                </td>
                <td className="py-3 px-4 text-slate-600 whitespace-nowrap">Microsoft Presidio</td>
                <td className="py-3 px-4 text-slate-600">
                  Requires Python runtime, spaCy NLP models, and Docker hosting; irreversible by default.
                </td>
                <td className="py-3 px-5 text-slate-800 font-medium">
                  Zero-dependency TypeScript runs in browser or Node in milliseconds with reversible token restoration.
                </td>
              </tr>
              <tr>
                <td className="py-3 px-5 font-medium text-slate-900 whitespace-nowrap">
                  Secret Detection
                </td>
                <td className="py-3 px-4 text-slate-600 whitespace-nowrap">Gitleaks / TruffleHog</td>
                <td className="py-3 px-4 text-slate-600">
                  Built for Git commit history; does not sanitize live AI prompts, support tickets, or CSV exports.
                </td>
                <td className="py-3 px-5 text-slate-800 font-medium">
                  Combines API key detection, Shannon entropy, and Luhn/IBAN checksums for live text and CSV files.
                </td>
              </tr>
              <tr>
                <td className="py-3 px-5 font-medium text-slate-900 whitespace-nowrap">
                  Compliance Proof
                </td>
                <td className="py-3 px-4 text-slate-600 whitespace-nowrap">Enterprise GRC Suites</td>
                <td className="py-3 px-4 text-slate-600">
                  Expensive enterprise platforms; small teams lack lightweight evidence for GDPR/SOC 2 data handling.
                </td>
                <td className="py-3 px-5 text-slate-800 font-medium">
                  Generates zero-leak Markdown and JSON audit certificates mapped directly to GDPR, SOC 2, PCI-DSS, and HIPAA.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      {/* Application Draft Builder + Pre-Application Launch Checklist */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <section className="xl:col-span-7 bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-start justify-between gap-4 pb-3 border-b border-slate-200">
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-slate-900">
                Tailored Application Draft (Codex for Open Source)
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Customize your GitHub details below and copy each answer directly into the OpenAI form.
              </p>
            </div>
            <button
              type="button"
              onClick={() =>
                handleCopy('full_draft', fullApplicationDraft, 'Full application draft copied')
              }
              className="inline-flex items-center gap-1.5 h-8 px-3 text-xs font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedKey === 'full_draft' ? (
                <Check className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              {copiedKey === 'full_draft' ? 'Copied Draft' : 'Copy All Fields'}
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label
                htmlFor="oss-github-handle"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Public GitHub Username
              </label>
              <input
                id="oss-github-handle"
                type="text"
                value={githubHandle}
                onChange={(e) => setGithubHandle(e.target.value)}
                className="w-full h-9 px-3 text-xs font-mono text-slate-900 bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
              />
            </div>

            <div>
              <label
                htmlFor="oss-repo-slug"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Public Repository Name
              </label>
              <input
                id="oss-repo-slug"
                type="text"
                value={repoSlug}
                onChange={(e) => setRepoSlug(e.target.value)}
                className="w-full h-9 px-3 text-xs font-mono text-slate-900 bg-white border border-slate-200 rounded-lg focus:outline-none focus:border-blue-600 focus:ring-2 focus:ring-blue-600/15"
              />
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label htmlFor="oss-role-field" className="text-xs font-medium text-slate-700">
                Maintainer Role & Write Access
              </label>
              <button
                type="button"
                onClick={() => handleCopy('role', maintainerRole, 'Maintainer role copied')}
                className="text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
              >
                {copiedKey === 'role' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <textarea
              id="oss-role-field"
              rows={2}
              value={maintainerRole}
              onChange={(e) => setMaintainerRole(e.target.value)}
              className="w-full p-3 text-xs text-slate-800 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-blue-600"
            />
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label htmlFor="oss-impact-field" className="text-xs font-medium text-slate-700">
                Project Importance & Ecosystem Benefit
              </label>
              <button
                type="button"
                onClick={() => handleCopy('impact', impactAnswer, 'Impact statement copied')}
                className="text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
              >
                {copiedKey === 'impact' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <textarea
              id="oss-impact-field"
              rows={5}
              value={impactAnswer}
              onChange={(e) => setImpactAnswer(e.target.value)}
              className="w-full p-3 text-xs leading-relaxed text-slate-800 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-blue-600"
            />
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label htmlFor="oss-usage-field" className="text-xs font-medium text-slate-700">
                Planned Use of Codex, API Credits & Codex Security
              </label>
              <button
                type="button"
                onClick={() => handleCopy('usage', codexUsageAnswer, 'Codex usage plan copied')}
                className="text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
              >
                {copiedKey === 'usage' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <textarea
              id="oss-usage-field"
              rows={4}
              value={codexUsageAnswer}
              onChange={(e) => setCodexUsageAnswer(e.target.value)}
              className="w-full p-3 text-xs leading-relaxed text-slate-800 bg-slate-50 border border-slate-200 rounded-lg focus:outline-none focus:bg-white focus:border-blue-600"
            />
          </div>
        </section>

        {/* Launch Checklist + Developer Adoption Snippets */}
        <div className="xl:col-span-5 space-y-6">
          <section className="bg-white border border-slate-200 rounded-xl p-5">
            <div className="flex items-center justify-between pb-3 border-b border-slate-200">
              <h3 className="text-sm font-semibold text-slate-900">
                Pre-Submission Maintainer Checklist
              </h3>
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {completedSteps} / {LAUNCH_STEPS.length}
              </span>
            </div>

            <ul className="divide-y divide-slate-200 mt-1">
              {LAUNCH_STEPS.map((step) => {
                const isDone = Boolean(checkedSteps[step.id]);
                return (
                  <li key={step.id} className="py-3">
                    <label className="flex items-start gap-3 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={isDone}
                        onChange={() =>
                          setCheckedSteps((prev) => ({ ...prev, [step.id]: !prev[step.id] }))
                        }
                        className="mt-0.5 w-4 h-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600 cursor-pointer"
                      />
                      <div>
                        <p
                          className={`text-xs font-medium ${
                            isDone ? 'line-through text-slate-400' : 'text-slate-900'
                          }`}
                        >
                          {step.title}
                        </p>
                        <p className="text-xs text-slate-500 mt-0.5 leading-relaxed">
                          {step.detail}
                        </p>
                      </div>
                    </label>
                  </li>
                );
              })}
            </ul>
          </section>

          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3 border-b border-slate-200">
              <h3 className="text-sm font-semibold text-slate-900">Drop-In TypeScript SDK</h3>
              <button
                type="button"
                onClick={() => handleCopy('sdk', SDK_SNIPPET, 'SDK snippet copied')}
                className="text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
              >
                {copiedKey === 'sdk' ? 'Copied' : 'Copy Code'}
              </button>
            </div>
            <pre className="p-4 text-[12px] leading-relaxed font-mono text-slate-800 bg-slate-50/70 overflow-x-auto">
              {SDK_SNIPPET}
            </pre>
          </section>

          <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
            <div className="flex items-center justify-between px-5 py-3 border-b border-slate-200">
              <h3 className="text-sm font-semibold text-slate-900">GitHub Actions CI Workflow</h3>
              <button
                type="button"
                onClick={() => handleCopy('ci', GITHUB_ACTION_SNIPPET, 'CI workflow copied')}
                className="text-xs font-medium text-blue-700 hover:text-blue-800 cursor-pointer"
              >
                {copiedKey === 'ci' ? 'Copied' : 'Copy YAML'}
              </button>
            </div>
            <pre className="p-4 text-[12px] leading-relaxed font-mono text-slate-800 bg-slate-50/70 overflow-x-auto">
              {GITHUB_ACTION_SNIPPET}
            </pre>
          </section>
        </div>
      </div>
    </div>
  );
};
