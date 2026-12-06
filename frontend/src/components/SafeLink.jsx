import React from 'react';

// Library and finding links come from data files and stored rows, and React
// 18 does not block javascript: hrefs. Only http(s) is ever made clickable;
// anything else (javascript:, data:, file:, relative, unparsable) is shown as
// plain text. The normalized URL is used, not the raw string.
export function safeHttpUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null;
  } catch {
    return null;
  }
}

export default function SafeLink({ href, children, ...props }) {
  const safe = safeHttpUrl(href);
  if (!safe) return <span {...props}>{children ?? href}</span>;
  return <a href={safe} target="_blank" rel="noopener noreferrer" {...props}>{children ?? href}</a>;
}
