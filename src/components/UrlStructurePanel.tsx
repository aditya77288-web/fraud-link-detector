import { Lock, Unlock, Hash, CheckCircle2, Copy, Check, Globe } from 'lucide-react';
import { ParsedUrlDetails } from '../utils/urlParser';
import { redactSensitiveUrl } from '../utils/historyStorage';

interface UrlStructurePanelProps {
  scannedResult: ParsedUrlDetails;
  copied: boolean;
  onCopyUrl: (url: string) => void;
}

export function UrlStructurePanel({ scannedResult, copied, onCopyUrl }: UrlStructurePanelProps) {
  const safeDisplayUrl = redactSensitiveUrl(scannedResult.normalizedUrl);
  const safeParsedUrl = new URL(safeDisplayUrl);
  const safeParams = Array.from(safeParsedUrl.searchParams.entries());
  return (
    <>
            {/* 4. Scanned URL Display with Safe Copy */}
            <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-4">
              <div className="flex items-center justify-between gap-2 mb-2">
                <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider">
                  Target URL (Safe Display)
                </span>
                <button
                  type="button"
                  onClick={() => onCopyUrl(safeDisplayUrl)}
                  className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-blue-400 transition-colors cursor-pointer"
                  title="Copy redacted URL"
                  aria-label="Copy redacted inspected URL"
                >
                  {copied ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                      <span className="text-emerald-400">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy redacted link</span>
                    </>
                  )}
                </button>
              </div>
              <div className="font-mono text-sm text-blue-300 break-all select-all bg-slate-900/60 p-3 rounded-lg border border-slate-800/80">
                {safeDisplayUrl}
              </div>
              <p className="text-[11px] text-slate-400 mt-2">
                Note: This link is rendered safely as plain text and will not automatically execute or navigate.
              </p>
            </div>

            {/* 5. URL Structural Elements Grid */}
            <div>
              <h3 className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-3">
                Client-Side Structural Analysis
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {/* Protocol Card */}
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3.5">
                  <div className="flex items-center justify-between text-xs text-slate-400 mb-1.5">
                    <span>Protocol Scheme</span>
                    {scannedResult.isHttps ? (
                      <Lock className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Unlock className="w-3.5 h-3.5 text-amber-400" />
                    )}
                  </div>
                  <div className="text-sm font-semibold font-mono text-slate-200">
                    {scannedResult.protocol}
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    {scannedResult.isHttps ? 'Encrypted TLS transport (note: does not alone guarantee safety)' : 'Unencrypted transport'}
                  </p>
                </div>

                {/* Hostname / Domain */}
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3.5">
                  <div className="flex items-center justify-between text-xs text-slate-400 mb-1.5">
                    <span>Host / Domain</span>
                    <Globe className="w-3.5 h-3.5 text-blue-400" />
                  </div>
                  <div className="text-sm font-semibold font-mono text-slate-200 break-all">
                    {scannedResult.hostname}
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    {scannedResult.isIpAddress ? 'Direct numeric IP address' : 'Standard domain name'}
                  </p>
                </div>

                {/* Subdomain depth */}
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3.5">
                  <div className="flex items-center justify-between text-xs text-slate-400 mb-1.5">
                    <span>Subdomains</span>
                    <span className="font-mono tabular-nums text-slate-300">
                      {scannedResult.subdomainCount}
                    </span>
                  </div>
                  <div className="text-sm font-semibold font-mono text-slate-200">
                    {scannedResult.subdomainCount === 0 ? 'Root domain' : `${scannedResult.subdomainCount} subdomain level(s)`}
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    Hierarchy within target host
                  </p>
                </div>

                {/* Pathname */}
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3.5">
                  <div className="flex items-center justify-between text-xs text-slate-400 mb-1.5">
                    <span>Resource Path</span>
                    <span className="text-[11px] text-slate-400 font-mono">
                      {safeParsedUrl.pathname.length} chars
                    </span>
                  </div>
                  <div className="text-sm font-semibold font-mono text-slate-200 break-all">
                    {safeParsedUrl.pathname}
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    Endpoint requested on host
                  </p>
                </div>

                {/* Query Parameters */}
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3.5">
                  <div className="flex items-center justify-between text-xs text-slate-400 mb-1.5">
                    <span>Query Parameters</span>
                    <Hash className="w-3.5 h-3.5 text-blue-400" />
                  </div>
                  <div className="text-sm font-semibold font-mono text-slate-200">
                    {scannedResult.paramCount} parameter(s) detected
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    {scannedResult.paramCount > 0 ? 'URL carries tracking or session data' : 'No query parameters attached'}
                  </p>
                </div>

                {/* Port Configuration */}
                <div className="bg-slate-950/60 border border-slate-800/80 rounded-xl p-3.5">
                  <div className="flex items-center justify-between text-xs text-slate-400 mb-1.5">
                    <span>Network Port</span>
                    <span className="text-[11px] text-slate-400 font-mono">
                      {scannedResult.port}
                    </span>
                  </div>
                  <div className="text-sm font-semibold font-mono text-slate-200">
                    Port {scannedResult.port}
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    Destination network port
                  </p>
                </div>
              </div>
            </div>

            {/* Query parameters list breakdown (if any) */}
            {safeParams.length > 0 && (
              <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-4">
                <span className="text-xs font-semibold text-slate-400 uppercase tracking-wider block mb-2">
                  Parameters List ({safeParams.length})
                </span>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs font-mono">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400">
                        <th className="py-2 pr-4 font-medium">Parameter Name</th>
                        <th className="py-2 font-medium">Value</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {safeParams.map(([key, value], i) => (
                        <tr key={i} className="hover:bg-slate-900/40">
                          <td className="py-2 pr-4 text-blue-400 font-semibold">{key}</td>
                          <td className="py-2 text-slate-300 break-all">{value}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* Structural Markers Identified */}
            <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4">
              <div className="flex items-center gap-2 mb-2 text-xs font-semibold text-slate-400 uppercase tracking-wider">
                <CheckCircle2 className="w-4 h-4 text-blue-400" />
                Structural Markers Identified
              </div>
              <ul className="text-xs text-slate-300 space-y-1.5 list-disc list-inside">
                <li>
                  <span className="font-medium text-slate-200">Host Type:</span>{' '}
                  {scannedResult.isIpv4
                    ? `Direct IPv4 address (${scannedResult.hostname})`
                    : scannedResult.isIpv6
                    ? `Direct IPv6 address (${scannedResult.hostname})`
                    : `Registered domain name (${scannedResult.hostname})`}
                </li>
                <li>
                  <span className="font-medium text-slate-200">Transport:</span>{' '}
                  {scannedResult.isHttps
                    ? 'HTTPS protocol with TLS encryption.'
                    : 'Unencrypted HTTP protocol.'}
                </li>
                <li>
                  <span className="font-medium text-slate-200">Authority Credentials:</span>{' '}
                  {scannedResult.hasAuthorityCredentials
                    ? `Credentials embedded in authority (redacted). True destination host is "${scannedResult.hostname}".`
                    : 'No embedded authority credentials.'}
                </li>
                <li>
                  <span className="font-medium text-slate-200">Network Port:</span>{' '}
                  {scannedResult.isNonStandardPort
                    ? `Non-standard port :${scannedResult.explicitPort} (${scannedResult.explicitPort === '8080' ? 'alternative/non-default HTTP port; ' : ''}standard defaults are 80 for HTTP and 443 for HTTPS; not proof of malicious activity).`
                    : `Standard default port (${scannedResult.port}).`}
                </li>
                <li>
                  <span className="font-medium text-slate-200">Character Encoding:</span>{' '}
                  {scannedResult.hasPunycode
                    ? 'Contains "xn--" Punycode label (internationalized domain name encoding).'
                    : 'Standard ASCII character domain.'}
                </li>
              </ul>
            </div>

    </>
  );
}
