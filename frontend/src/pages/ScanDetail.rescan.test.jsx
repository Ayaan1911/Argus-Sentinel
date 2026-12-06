import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, act, fireEvent } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router-dom';

vi.mock('../api/client', () => ({ default: { get: vi.fn(), post: vi.fn() } }));

import client from '../api/client';
import ScanDetail, { StageStatusBar, describeDropped } from './ScanDetail';

const OLD_ID = 'old-scan-id';
const NEW_ID = 'new-scan-id';
const OK = { status: 'success', detail: null };

const summary = (id) => ({
  data: { scan_id: id, target: 'example.com', total_findings: 0,
    by_severity: { critical: 0, high: 0, medium: 0, low: 0, informational: 0 },
    by_type: {}, top_findings: [], combined_risk_level: 'informational', audience: 'pentester' },
});

function mockApi({ status = 'completed', stage_status = {} } = {}) {
  client.get.mockImplementation((url) => {
    if (url.includes('/status')) {
      return Promise.resolve({ data: { scan_id: OLD_ID, target: 'example.com', audience: 'pentester',
        status, stage_status, finding_count: 0 } });
    }
    if (url.includes('/summary')) return Promise.resolve(summary(OLD_ID));
    return Promise.resolve({ data: [] });
  });
}

function renderAt(id = OLD_ID) {
  return render(
    <MemoryRouter initialEntries={[`/scan/${id}`]}>
      <Routes>
        <Route path="/scan/:scan_id" element={<ScanDetail />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('describeDropped', () => {
  it('reads the counts and reasons in plain words', () => {
    expect(describeDropped({ count: 3, reasons: { blocked_address: 2, unresolvable: 1 } }))
      .toBe('3 hosts dropped: 2 resolved to a blocked address, 1 did not resolve');
    expect(describeDropped({ count: 1, reasons: { out_of_scope: 1 } }))
      .toBe("1 host dropped: 1 outside the target's domain");
  });

  it('keeps an unknown reason readable and says nothing when nothing was dropped', () => {
    expect(describeDropped({ count: 2, reasons: { some_new_reason: 2 } })).toBe('2 hosts dropped: 2 some new reason');
    expect(describeDropped({ count: 2 })).toBe('2 hosts dropped');
    for (const none of [undefined, null, {}, { count: 0, reasons: {} }, { count: 'x' }]) {
      expect(describeDropped(none)).toBeNull();
    }
  });
});

describe('StageStatusBar dropped hosts', () => {
  it('shows the pill on the stage that dropped hosts, next to its normal pill, and only there', () => {
    const stageStatus = {
      subfinder: OK,
      httpx: { ...OK, dropped: { count: 2, reasons: { blocked_address: 1, unresolvable: 1 } } },
      nmap: OK,
    };
    const { container } = render(<StageStatusBar stageStatus={stageStatus} findings={[]} summary={null} />);
    const cards = container.querySelectorAll('.editorial-stage-status');
    expect(cards).toHaveLength(3);
    expect(cards[1].textContent).toContain('0 found');
    expect(cards[1].textContent).toContain('2 hosts dropped: 1 resolved to a blocked address, 1 did not resolve');
    expect(cards[0].textContent).not.toContain('dropped');
    expect(cards[2].textContent).not.toContain('dropped');
  });

  it('uses the same pill as a stage that stopped early', () => {
    const stageStatus = {
      nuclei: { ...OK, stopped_early: true, dropped: { count: 1, reasons: { blocked_address: 1 } } },
    };
    const { container } = render(<StageStatusBar stageStatus={stageStatus} findings={[]} summary={null} />);
    const pills = [...container.querySelectorAll('.editorial-stage-status span.rounded-full')];
    expect(pills).toHaveLength(2);
    expect(pills[0].className).toBe(pills[1].className); // both "partial"
    expect(pills[0].textContent).toContain('stopped early');
    expect(pills[1].textContent).toContain('1 host dropped');
  });

  it('shows nothing extra for old stage records without a dropped key', () => {
    const { container } = render(<StageStatusBar stageStatus={{ httpx: OK }} findings={[]} summary={null} />);
    expect(container.textContent).not.toContain('dropped');
  });
});

describe('Rescan', () => {
  beforeEach(() => {
    client.get.mockReset();
    client.post.mockReset();
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.resetModules();
  });

  it('starts a forced scan of the same target and audience, then opens the new scan', async () => {
    mockApi();
    client.post.mockResolvedValue({ data: { id: NEW_ID } });
    client.get.mockImplementation((url) => {
      if (url.includes('/status')) {
        const id = url.includes(NEW_ID) ? NEW_ID : OLD_ID;
        return Promise.resolve({ data: { scan_id: id, target: 'example.com', audience: 'pentester',
          status: id === NEW_ID ? 'running' : 'completed', stage_status: {}, finding_count: 0 } });
      }
      if (url.includes('/summary')) return Promise.resolve(summary(OLD_ID));
      return Promise.resolve({ data: [] });
    });

    renderAt();
    const button = await screen.findByRole('button', { name: /rescan/i });
    await act(async () => { fireEvent.click(button); });

    expect(client.post).toHaveBeenCalledExactlyOnceWith('/scans/', {
      target: 'example.com', audience: 'pentester', force_rescan: true,
    });
    // the page moved to the new scan and polled it
    await vi.waitFor(() => expect(client.get).toHaveBeenCalledWith(`/scans/${NEW_ID}/status`));
    expect(screen.queryByRole('button', { name: /rescan/i })).toBeNull(); // new scan is still running
  });

  it('is offered for a failed scan too, not while one is running', async () => {
    mockApi({ status: 'failed' });
    renderAt();
    expect(await screen.findByRole('button', { name: /rescan/i })).toBeTruthy();

    mockApi({ status: 'running' });
    renderAt();
    await screen.findAllByText('running');
    expect(screen.getAllByRole('button', { name: /rescan/i })).toHaveLength(1); // only the failed page's
  });

  it('says so when the new scan cannot be started', async () => {
    mockApi();
    client.post.mockRejectedValue({ response: { status: 429 } });
    renderAt();
    const button = await screen.findByRole('button', { name: /rescan/i });
    await act(async () => { fireEvent.click(button); });
    expect((await screen.findByRole('alert')).textContent).toContain('Could not start a new scan');
    expect(screen.getByRole('button', { name: /rescan/i })).toBeTruthy(); // can try again
  });

  it('is not shown in the public demo build', async () => {
    vi.stubEnv('VITE_DEMO_MODE', 'true');
    vi.resetModules();
    const { default: DemoScanDetail } = await import('./ScanDetail');
    mockApi();
    render(
      <MemoryRouter initialEntries={[`/scan/${OLD_ID}`]}>
        <Routes><Route path="/scan/:scan_id" element={<DemoScanDetail />} /></Routes>
      </MemoryRouter>,
    );
    await screen.findAllByText('completed');
    expect(screen.queryByRole('button', { name: /rescan/i })).toBeNull();
  });
});
