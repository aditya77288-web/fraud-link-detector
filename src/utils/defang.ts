/**
 * Defangs URLs and hostnames for safe plain-text sharing and SOC triage display.
 * Converts http/https schemes to hxxp/hxxps and replaces dots in the host with [.].
 */

export function defangHost(host: string): string {
  if (!host) return '';
  return host.replace(/\./g, '[.]');
}

export function defangUrl(rawUrl: string): string {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) return '';

  const schemeMatch = trimmed.match(/^(https?):\/\/(.*)$/i);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase() === 'https' ? 'hxxps' : 'hxxp';
    const rest = schemeMatch[2];
    const boundaryIdx = rest.search(/[/?#]/);
    const authority = boundaryIdx === -1 ? rest : rest.slice(0, boundaryIdx);
    const suffix = boundaryIdx === -1 ? '' : rest.slice(boundaryIdx);

    // Split optional userinfo@host:port
    const atIdx = authority.lastIndexOf('@');
    const userInfo = atIdx !== -1 ? authority.slice(0, atIdx + 1) : '';
    const hostPort = atIdx !== -1 ? authority.slice(atIdx + 1) : authority;

    // Separate :port if not IPv6 bracketed without port
    let host = hostPort;
    let port = '';
    if (hostPort.startsWith('[')) {
      const closeIdx = hostPort.indexOf(']');
      if (closeIdx !== -1) {
        host = hostPort.slice(0, closeIdx + 1);
        port = hostPort.slice(closeIdx + 1);
      }
    } else {
      const colonIdx = hostPort.indexOf(':');
      if (colonIdx !== -1) {
        host = hostPort.slice(0, colonIdx);
        port = hostPort.slice(colonIdx);
      }
    }

    return `${scheme}://${defangHost(userInfo)}${defangHost(host)}${port}${suffix}`;
  }

  // Fallback for schemeless host/path strings
  const boundaryIdx = trimmed.search(/[/?#]/);
  const authority = boundaryIdx === -1 ? trimmed : trimmed.slice(0, boundaryIdx);
  const suffix = boundaryIdx === -1 ? '' : trimmed.slice(boundaryIdx);
  return `${defangHost(authority)}${suffix}`;
}
