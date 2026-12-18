import { useState, useEffect, useRef } from 'react';
import { Header, WorkspaceView, ThemeMode } from './components/Header';
import { UrlInputSection, DetectedCandidate } from './components/UrlInputSection';
import { ScanResultsSection } from './components/ScanResultsSection';
import { RecentScansSection } from './components/RecentScansSection';
import { SafetyNotice } from './components/SafetyNotice';
import { PlatformTips } from './components/PlatformTips';
import { parseUrl, ParsedUrlDetails } from './utils/urlParser';
import { assessUrlRisk } from './utils/riskEngine';
import {
  loadScanHistory,
  addScanToHistory,
  clearScanHistory,
  ScanHistoryItem,
} from './utils/historyStorage';
import { ThreatIntelligenceState } from './types/threat';
import { ReconClientState } from './types/recon';
import { RedirectClientState } from './types/redirect';
import { ThreatIntelClientState } from './types/threatIntel';
import { parseShareTargetParams, cleanShareQueryParams } from './utils/shareTarget';
import { analyzeBrandImpersonation } from './utils/lookalikeEngine';
import { BrandImpersonationAnalysis } from './types/brand';

const THEME_STORAGE_KEY = 'fld-theme';

export default function App() {
  const [theme, setTheme] = useState<ThemeMode>(() => {
    if (typeof window !== 'undefined') {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === 'light' || saved === 'dark') return saved;
    }
    return 'dark';
  });
  const [activeView, setActiveView] = useState<WorkspaceView>('triage-queue');
  const [inputUrl, setInputUrl] = useState('');
  const [scannedResult, setScannedResult] = useState<ParsedUrlDetails | null>(null);
  const [impersonationState, setImpersonationState] = useState<BrandImpersonationAnalysis | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [threatState, setThreatState] = useState<ThreatIntelligenceState>({ status: 'idle' });
  const [threatIntelState, setThreatIntelState] = useState<ThreatIntelClientState>({ status: 'idle', data: null });
  const [reconState, setReconState] = useState<ReconClientState>({ status: 'idle', data: null });
  const [redirectState, setRedirectState] = useState<RedirectClientState>({ status: 'idle', data: null });
  const [incomingCandidate, setIncomingCandidate] = useState<DetectedCandidate | null>(null);
  const [sharedSourceLabel, setSharedSourceLabel] = useState<string | null>(null);

  const scanIdRef = useRef(0);
  const scanTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const scanAbortRef = useRef<AbortController | null>(null);

  // Apply light/dark root class and meta theme-color
  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.classList.toggle('dark', theme === 'dark');
      const metaTheme = document.querySelector('meta[name="theme-color"]');
      if (metaTheme) {
        metaTheme.setAttribute('content', theme === 'dark' ? '#0F1417' : '#F6FAFE');
      }
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, theme);
      } catch {
        // Ignore storage write restriction
      }
    }
  }, [theme]);

  // Load local scan history and inspect Web Share Target / autostart params
  useEffect(() => {
    setHistory(loadScanHistory());

    if (typeof window !== 'undefined' && window.location.search) {
      const params = new URLSearchParams(window.location.search);
      const autostart = params.get('autostart');
      const shareResult = parseShareTargetParams(params);

      if (shareResult.hasShare) {
        cleanShareQueryParams();
        if (shareResult.urls.length > 0 && shareResult.primaryUrl) {
          setInputUrl(shareResult.primaryUrl);
          setIncomingCandidate({
            urls: shareResult.urls,
            primaryUrl: shareResult.primaryUrl,
            source: 'share',
          });
        }
      } else if (autostart === '1') {
        setActiveView('active-scan');
      }
    }
  }, []);

  const handleToggleTheme = () => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  const executeScan = (urlToScan: string, fromShare = false) => {
    const trimmed = urlToScan.trim();
    if (!trimmed) return;

    const scanId = ++scanIdRef.current;
    if (scanTimerRef.current) clearTimeout(scanTimerRef.current);
    scanAbortRef.current?.abort();
    const controller = new AbortController();
    scanAbortRef.current = controller;

    setIsScanning(true);
    setSharedSourceLabel(fromShare ? 'Received via Mobile Share Sheet' : null);
    setActiveView('active-scan');

    scanTimerRef.current = setTimeout(() => {
      scanTimerRef.current = null;
      if (scanId !== scanIdRef.current) return;
      const details = parseUrl(trimmed);
      setScannedResult(details);

      if (details && details.isValid) {
        const impersonation = analyzeBrandImpersonation(details);
        setImpersonationState(impersonation);
        const assessment = assessUrlRisk(details, impersonation);
        const updatedHistory = addScanToHistory(details, assessment);
        setHistory(updatedHistory);

        // 1. Google Safe Browsing quick check
        setThreatState({ status: 'checking' });
        fetch('/api/threat-check', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({ url: details.normalizedUrl }),
        })
          .then(async (res) => {
            if (scanId !== scanIdRef.current) return;
            if (!res.ok) {
              setThreatState({
                status: 'unavailable',
                message: 'Threat intelligence service is temporarily unavailable. Local heuristic analysis remains active.',
              });
              return;
            }

            const data = await res.json();
            if (scanId !== scanIdRef.current) return;
            if (!data.configured) {
              setThreatState({
                status: 'unconfigured',
                message: 'Threat intelligence is not configured on this server. Running offline structural heuristic mode only.',
              });
            } else if (data.isThreat) {
              setThreatState({
                status: 'threat_detected',
                threatTypes: data.threatTypes || [],
                cacheDuration: data.cacheDuration,
                evaluatedAt: data.evaluatedAt,
              });
            } else {
              setThreatState({
                status: 'clean',
                message: 'No threat records found in Google Safe Browsing. This does not guarantee the URL is safe.',
                evaluatedAt: data.evaluatedAt,
              });
            }
          })
          .catch(() => {
            if (scanId !== scanIdRef.current) return;
            setThreatState({
              status: 'unavailable',
              message: 'Threat intelligence service is temporarily unavailable. Local heuristic analysis remains active.',
            });
          });

        // 2. Recon state is returned by /api/threat-intel to avoid duplicate DNS/RDAP lookups
        setReconState({ status: 'checking', data: null });

        // 3. Hop-by-hop redirect inspection
        setRedirectState({ status: 'checking', data: null });
        fetch('/api/redirect-chain', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({ url: details.normalizedUrl }),
        })
          .then(async (res) => {
            if (scanId !== scanIdRef.current) return;
            if (!res.ok) {
              setRedirectState({
                status: 'unavailable',
                data: null,
                errorMessage: 'Redirect inspection service is temporarily unavailable.',
              });
              return;
            }

            const chainData = await res.json();
            if (scanId !== scanIdRef.current) return;
            setRedirectState({
              status: 'completed',
              data: chainData,
            });
          })
          .catch(() => {
            if (scanId !== scanIdRef.current) return;
            setRedirectState({
              status: 'unavailable',
              data: null,
              errorMessage: 'Unable to connect to redirect inspection service.',
            });
          });

        // 4. Multi-source threat intelligence correlation + DNS/RDAP recon
        setThreatIntelState({ status: 'checking', data: null });
        fetch('/api/threat-intel', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          signal: controller.signal,
          body: JSON.stringify({ url: details.normalizedUrl }),
        })
          .then(async (res) => {
            if (scanId !== scanIdRef.current) return;
            if (!res.ok) {
              setReconState({
                status: 'error',
                data: null,
                errorMessage: 'DNS and domain registration reconnaissance is temporarily unavailable.',
              });
              setThreatIntelState({
                status: 'error',
                data: null,
                errorMessage: 'Multi-source threat intelligence is temporarily unavailable.',
              });
              return;
            }

            const intelData = await res.json();
            if (scanId !== scanIdRef.current) return;
            if (intelData.reconData) {
              setReconState({ status: 'completed', data: intelData.reconData });
            } else {
              setReconState({
                status: 'error',
                data: null,
                errorMessage: 'DNS and domain registration reconnaissance is temporarily unavailable.',
              });
            }
            setThreatIntelState({
              status: 'completed',
              data: intelData,
            });
          })
          .catch(() => {
            if (scanId !== scanIdRef.current) return;
            setReconState({
              status: 'error',
              data: null,
              errorMessage: 'Unable to connect to reconnaissance service.',
            });
            setThreatIntelState({
              status: 'error',
              data: null,
              errorMessage: 'Unable to connect to threat intelligence correlation service.',
            });
          });
      } else {
        setImpersonationState(null);
        setThreatState({ status: 'idle' });
        setThreatIntelState({ status: 'idle', data: null });
        setReconState({ status: 'idle', data: null });
        setRedirectState({ status: 'idle', data: null });
      }

      if (scanId === scanIdRef.current) setIsScanning(false);
    }, 150);
  };

  const handleScan = (urlToScan?: string) => {
    const target =
      typeof urlToScan === 'string' && urlToScan.trim()
        ? urlToScan.trim()
        : inputUrl;
    const isFromShare = incomingCandidate?.source === 'share' && target === incomingCandidate.primaryUrl;
    executeScan(target, isFromShare);
  };

  const handleClear = () => {
    scanIdRef.current += 1;
    if (scanTimerRef.current) clearTimeout(scanTimerRef.current);
    scanTimerRef.current = null;
    scanAbortRef.current?.abort();
    scanAbortRef.current = null;
    setInputUrl('');
    setScannedResult(null);
    setImpersonationState(null);
    setThreatState({ status: 'idle' });
    setThreatIntelState({ status: 'idle', data: null });
    setReconState({ status: 'idle', data: null });
    setRedirectState({ status: 'idle', data: null });
    setSharedSourceLabel(null);
    setIsScanning(false);
  };

  const handleSelectRecentUrl = (url: string) => {
    setInputUrl(url);
    executeScan(url);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleClearHistory = () => {
    clearScanHistory();
    setHistory([]);
  };

  // Compute live feeds readiness summary from correlation state
  const feedsSummary =
    threatIntelState.status === 'checking'
      ? 'Querying Intel Feeds...'
      : threatIntelState.status === 'completed' && threatIntelState.data
      ? `${threatIntelState.data.providers.filter((p) => p.status !== 'unconfigured' && p.status !== 'unavailable').length}/${threatIntelState.data.providers.length} Intel Feeds Responded`
      : '3/3 Intel Feeds Ready';

  return (
    <div className="min-h-screen flex flex-col bg-light-surface dark:bg-dark-surface text-light-on-surface dark:text-dark-on-surface transition-colors duration-surface-enter ease-surface-enter">
      {/* Top App Shell Header (+ Desktop Sticky Command Bar in Active Scan view) */}
      <Header
        activeView={activeView}
        onSelectView={setActiveView}
        theme={theme}
        onToggleTheme={handleToggleTheme}
        feedsSummary={feedsSummary}
      >
        {activeView === 'active-scan' && (
          <div className="hidden lg:block">
            <UrlInputSection
              variant="command-bar"
              inputUrl={inputUrl}
              setInputUrl={setInputUrl}
              onScan={handleScan}
              onClear={handleClear}
              isScanning={isScanning}
              incomingCandidate={incomingCandidate}
              onDismissIncomingCandidate={() => setIncomingCandidate(null)}
            />
          </div>
        )}
      </Header>

      {/* Mobile Non-Sticky Command Bar when in Active Scan view */}
      {activeView === 'active-scan' && (
        <div className="lg:hidden">
          <UrlInputSection
            variant="command-bar"
            inputUrl={inputUrl}
            setInputUrl={setInputUrl}
            onScan={handleScan}
            onClear={handleClear}
            isScanning={isScanning}
            incomingCandidate={incomingCandidate}
            onDismissIncomingCandidate={() => setIncomingCandidate(null)}
          />
        </div>
      )}

      {/* Main Content */}
      <main className="flex-1 max-w-[1440px] w-full mx-auto px-gutter-lg sm:px-page-margin py-section flex flex-col gap-gutter-xl">
        {activeView === 'active-scan' ? (
          <ScanResultsSection
            scannedResult={scannedResult}
            threatState={threatState}
            reconState={reconState}
            redirectState={redirectState}
            impersonationState={impersonationState}
            threatIntelState={threatIntelState}
            sharedSourceLabel={sharedSourceLabel}
            onReturnToQueue={() => setActiveView('triage-queue')}
          />
        ) : (
          <>
            <UrlInputSection
              variant="console"
              inputUrl={inputUrl}
              setInputUrl={setInputUrl}
              onScan={handleScan}
              onClear={handleClear}
              isScanning={isScanning}
              incomingCandidate={incomingCandidate}
              onDismissIncomingCandidate={() => setIncomingCandidate(null)}
            />

            {/* Bottom Split: Recent Scans (Left 8 cols) + Platform Triage & Safety (Right 4 cols) */}
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-gutter-xl items-start">
              <div className="lg:col-span-8 min-w-0">
                <RecentScansSection
                  history={history}
                  onClearHistory={handleClearHistory}
                  onSelectUrl={handleSelectRecentUrl}
                />
              </div>

              <aside className="lg:col-span-4 flex flex-col gap-gutter-lg min-w-0">
                <PlatformTips />
                <SafetyNotice />
              </aside>
            </div>
          </>
        )}
      </main>

      {/* Footer */}
      <footer className="border-t border-light-outline-variant dark:border-dark-outline-variant bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest py-gutter-lg transition-colors duration-surface-enter">
        <div className="max-w-[1440px] mx-auto px-gutter-lg sm:px-page-margin flex flex-col sm:flex-row items-center justify-between gap-gutter-sm">
          <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            Fraud Link Detector · Client-side URL parsing + on-demand threat intelligence
          </p>
          <p className="font-mono text-mono-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
            Zero auto-navigation guarantee
          </p>
        </div>
      </footer>
    </div>
  );
}
