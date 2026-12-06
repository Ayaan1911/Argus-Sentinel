import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

const entry = (links) => ({ service: 'Evil', description: 'd', risk_level: 'low', learning_resources: links });

vi.mock('../api/client', () => ({
  default: {
    get: vi.fn((url) => Promise.resolve({
      data: url.endsWith('/services')
        ? { evil: entry(['https://owasp.org/ok', 'javascript:alert(document.domain)', 'data:text/html,x', 'file:///etc/passwd']) }
        : {},
    })),
  },
}));

import Intelligence from './Intelligence';

describe('Intelligence library links', () => {
  it('links only http(s), with noopener noreferrer, and shows the rest as text', async () => {
    const { container } = render(<MemoryRouter><Intelligence /></MemoryRouter>);
    await waitFor(() => expect(screen.getByText('https://owasp.org/ok')).toBeTruthy());

    const links = [...container.querySelectorAll('a[href]')];
    expect(links.map(a => a.getAttribute('href'))).toEqual(['https://owasp.org/ok']);
    expect(links[0].getAttribute('rel')).toBe('noopener noreferrer');
    // the unsafe ones are still visible, but inert
    expect(screen.getByText('javascript:alert(document.domain)').closest('a')).toBeNull();
    expect(screen.getByText('data:text/html,x').closest('a')).toBeNull();
    expect(screen.getByText('file:///etc/passwd').closest('a')).toBeNull();
  });
});
