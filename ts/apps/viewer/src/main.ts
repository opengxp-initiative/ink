import { element, id } from './dom.ts';
import { EvidenceIndex } from './evidence.ts';
import { renderHistory, renderReport, renderTrace, renderVModel } from './render.ts';
import type { Expectations, Inspection } from './types.ts';

type Inspect = (
  bundle: Uint8Array,
  roots: string,
  asOf: string,
  policy: string,
  commit: string,
  signature: string,
) => string;
const views = ['report', 'trace', 'v-model', 'history'];
const withheld = 'Evidence views are available after a passing verification.';
const MAX_FILE_BYTES = 512 * 1024 * 1024;
const MAX_ROOT_BYTES = 64 * 1024;

export function mountViewer(inspect: Inspect) {
  new Viewer(inspect);
}

class Viewer {
  private readonly bundle = id<HTMLInputElement>('bundle');
  private readonly roots = id<HTMLInputElement>('roots');
  private readonly rootText = id<HTMLTextAreaElement>('root-text');
  private readonly asOf = id<HTMLInputElement>('as-of');
  private readonly policy = id<HTMLInputElement>('expected-policy');
  private readonly commit = id<HTMLInputElement>('expected-commit');
  private readonly signature = id<HTMLInputElement>('required-signature');
  private readonly search = id<HTMLInputElement>('requirement-search');
  private readonly historyKind = id<HTMLSelectElement>('history-kind');
  private readonly verifyButton = id<HTMLButtonElement>('verify');
  private readonly printButton = id<HTMLButtonElement>('print');
  private readonly saveButton = id<HTMLButtonElement>('save');
  private receipt?: string;
  private readonly tabs = views.map(view => id<HTMLButtonElement>('tab-' + view));
  private readonly panels = views.map(view => id(view));
  private evidence?: EvidenceIndex;
  private renderedVModel = false;
  private renderedHistory = false;
  private generation = 0;

  constructor(private readonly inspect: Inspect) {
    this.asOf.value = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
    id<HTMLFormElement>('bundle-form').addEventListener('submit', event => {
      event.preventDefault();
      void this.run();
    });
    for (const input of [this.bundle, this.roots, this.rootText, this.asOf, this.policy, this.commit, this.signature]) {
      input.addEventListener('input', () => {
        this.clearResult();
        this.status('idle', 'Ready to verify', 'Verify the selected bundle with the current inputs.');
      });
    }
    this.search.addEventListener('input', () => this.updateTrace());
    this.historyKind.addEventListener('change', () => this.updateHistory());
    this.printButton.addEventListener('click', () => window.print());
    this.saveButton.addEventListener('click', () => {
      if (!this.receipt) return;
      const link = element('a');
      const url = URL.createObjectURL(new Blob([this.receipt], { type: 'application/json' }));
      link.href = url;
      link.download = 'ink-review.json';
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    this.tabs.forEach((tab, index) => {
      tab.addEventListener('click', () => this.activate(index));
      tab.addEventListener('keydown', event => this.tabKey(event, index));
    });
  }

  private async run() {
    this.clearResult();
    const generation = this.generation;
    const file = this.bundle.files?.[0];
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      this.status('error', 'Verification unavailable', 'This viewer accepts bundle files up to 512 MiB.');
      return;
    }
    this.verifyButton.disabled = true;
    this.status('working', 'Verifying bundle…', 'Evidence is hidden while the verifier runs.');
    try {
      const roots = await readRoots(Array.from(this.roots.files ?? []), this.rootText.value);
      const asOf = this.asOf.value.trim();
      const expected = {
        policy: this.policy.value.trim(),
        commit: this.commit.value.trim(),
        signature: this.signature.value,
      };
      await afterPaint();
      if (generation !== this.generation) return;
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (generation !== this.generation) return;
      const result: Inspection = JSON.parse(
        this.inspect(bytes, JSON.stringify(roots), asOf, expected.policy, expected.commit, expected.signature),
      );
      this.show(result, expected);
    } catch (error) {
      if (generation === this.generation) {
        const detail =
          error instanceof Error ? error.message : 'The viewer could not read or verify the selected files.';
        this.status('error', 'Verification unavailable', detail);
      }
    } finally {
      if (generation === this.generation) this.verifyButton.disabled = false;
    }
  }

  private show(result: Inspection, expected: Expectations) {
    const report = result.report;
    if (!report || !result.fileDigest) {
      this.status('error', 'Verification unavailable', result.error ?? 'The verifier did not produce a report.');
      return;
    }
    if (report.result === 'PASS' && !result.error && result.evidence) {
      this.evidence = new EvidenceIndex(result.evidence);
    }
    const codes = [...new Set(report.checks.flatMap(check => check.findings.map(finding => finding.code)))];
    const shownCodes = codes.slice(0, 7);
    const codeText = shownCodes.length
      ? ' Findings: ' + shownCodes.join(', ') + (codes.length > 7 ? ', and more.' : '.')
      : '';
    const descriptions = {
      PASS: 'The bundle passed the reported checks.',
      FAIL: 'The bundle failed verification. Evidence is withheld.',
      INDETERMINATE: 'Verification is indeterminate. Evidence is withheld.',
    };
    const traceToolbar = this.search.closest<HTMLElement>('.trace-toolbar');
    if (traceToolbar) traceToolbar.hidden = !this.evidence;
    id('report').replaceChildren(renderReport(report, result.fileDigest, expected, this.evidence));
    id('trace-content').replaceChildren(this.evidence ? '' : element('p', withheld, 'muted'));
    id('v-model').replaceChildren(this.evidence ? '' : element('p', withheld, 'muted'));
    id('history-toolbar').hidden = !this.evidence;
    id('history-content').replaceChildren(this.evidence ? '' : element('p', withheld, 'muted'));
    id('print-digest').replaceChildren('Bundle digest: ', element('code', result.fileDigest));
    if (this.evidence) {
      id('print-digest').append(
        element('br'),
        'Manifest digest: ',
        element('code', this.evidence.evidence.manifestDigest),
      );
    }
    id('print-digest').append(
      element('br'),
      'As of ' + report.asOf + ' · Expected policy ' + (expected.policy || 'unspecified'),
      element('br'),
      'Expected commit ' +
        (expected.commit || 'unspecified') +
        ' · Required signature ' +
        (expected.signature || 'unspecified'),
    );
    this.receipt = result.receipt;
    this.saveButton.hidden = id('save-hint').hidden = !this.receipt;
    this.status(report.result.toLowerCase(), report.result, (result.error ?? descriptions[report.result]) + codeText);
    id('view-tabs').hidden = false;
    this.printButton.hidden = false;
    this.activate(0);
  }

  private status(state: string, verdict: string, description: string) {
    id('status').dataset.state = state;
    id('verdict').textContent = verdict;
    id('status-description').textContent = description;
  }

  private clearResult() {
    this.generation++;
    this.evidence = undefined;
    this.renderedVModel = false;
    this.renderedHistory = false;
    this.verifyButton.disabled = false;
    this.printButton.hidden = true;
    this.receipt = undefined;
    this.saveButton.hidden = id('save-hint').hidden = true;
    id('view-tabs').hidden = true;
    for (const panel of this.panels) panel.hidden = true;
    for (const name of ['report', 'trace-content', 'v-model', 'history-content', 'print-digest'])
      id(name).replaceChildren();
    this.search.value = '';
    this.historyKind.value = '';
  }

  private activate(index: number) {
    if (index === 1) this.updateTrace();
    if (index === 3 && !this.renderedHistory) this.updateHistory();
    if (index === 2 && this.evidence && !this.renderedVModel) {
      this.renderedVModel = true;
      id('v-model').replaceChildren(renderVModel(this.evidence));
    }
    this.tabs.forEach((tab, position) => {
      tab.setAttribute('aria-selected', String(position === index));
      tab.tabIndex = position === index ? 0 : -1;
      this.panels[position].hidden = position !== index;
    });
  }

  private updateTrace() {
    if (this.evidence) id('trace-content').replaceChildren(renderTrace(this.evidence, this.search.value));
  }

  private updateHistory() {
    if (!this.evidence) return;
    id('history-content').replaceChildren(renderHistory(this.evidence, this.historyKind.value));
    this.renderedHistory = true;
  }

  private tabKey(event: KeyboardEvent, index: number) {
    const count = this.tabs.length;
    const positions: Record<string, number> = {
      ArrowLeft: (index + count - 1) % count,
      ArrowRight: (index + 1) % count,
      Home: 0,
      End: count - 1,
    };
    if (!Object.hasOwn(positions, event.key)) return;
    const next = positions[event.key];
    event.preventDefault();
    this.activate(next);
    this.tabs[next].focus();
  }
}

async function readRoots(files: File[], pasted: string) {
  if (files.some(file => file.size > MAX_ROOT_BYTES) || pasted.length > MAX_ROOT_BYTES) {
    throw new Error('Each trust root input must be smaller than 64 KiB.');
  }
  const inputs = await Promise.all(files.map(file => file.text()));
  return [...inputs, pasted].flatMap(input => {
    const trimmed = input.trim();
    if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) return [trimmed];
    return trimmed
      .split(/\r?\n/)
      .map(line => line.trim())
      .filter(Boolean);
  });
}

function afterPaint() {
  return new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve())));
}
