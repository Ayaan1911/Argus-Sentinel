import { render, screen } from '@testing-library/react';
import { describe, it, expect } from 'vitest';
import SafeLink, { safeHttpUrl } from './SafeLink';

describe('SafeLink', () => {
  it('links http and https with noopener noreferrer', () => {
    render(<SafeLink href="https://example.com/a">docs</SafeLink>);
    const a = screen.getByText('docs');
    expect(a.tagName).toBe('A');
    expect(a.getAttribute('href')).toBe('https://example.com/a');
    expect(a.getAttribute('rel')).toBe('noopener noreferrer');
    expect(a.getAttribute('target')).toBe('_blank');
    expect(safeHttpUrl('http://example.com')).toBe('http://example.com/');
  });

  it.each([
    'javascript:alert(document.domain)',
    'JaVaScRiPt:alert(1)',
    '  javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'file:///etc/passwd',
    'vbscript:msgbox(1)',
    'ftp://example.com/x',
    '//example.com/x',
    '/relative/path',
    'not a url',
    '',
    undefined,
  ])('renders %s as plain text, never a link', (href) => {
    const { container } = render(<SafeLink href={href}>label</SafeLink>);
    expect(container.querySelector('a')).toBeNull();
    expect(container.querySelector('[href]')).toBeNull();
    expect(screen.getByText('label')).toBeTruthy();
    expect(safeHttpUrl(href)).toBeNull();
  });
});
