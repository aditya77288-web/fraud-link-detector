import React, { useRef, useState, useEffect } from 'react';
import { extractUrlsFromText, readClipboardSafely } from '../utils/clipboardUrl';

export interface DetectedCandidate {
  urls: string[];
  primaryUrl: string;
  source: 'button' | 'paste' | 'share';
}

interface UrlInputSectionProps {
  inputUrl: string;
  setInputUrl: (val: string) => void;
  onScan: (urlToScan?: string) => void;
  onClear: () => void;
  isScanning?: boolean;
  incomingCandidate?: DetectedCandidate | null;
  onDismissIncomingCandidate?: () => void;
  variant?: 'console' | 'command-bar';
}

interface NoticeState {
  type: 'info' | 'denied';
  text: string;
}

const SAMPLE_URLS = [
  {
    label: 'Punycode (xn--)',
    url: 'https://xn--e1afmkfd.example/login',
    isClean: false,
  },
  {
    label: 'IP & Port 8080',
    url: 'http://192.0.2.1:8080/login',
    isClean: false,
  },
  {
    label: 'Authority @ Credentials',
    url: 'https://example.com@192.0.2.1/login',
    isClean: false,
  },
  {
    label: 'URL shortener',
    url: 'https://bit.ly/3xSampleNotice',
    isClean: false,
  },
  {
    label: 'Clean HTTPS (about-us)',
    url: 'https://www.example.com/about-us',
    isClean: true,
  },
];

export function UrlInputSection({
  inputUrl,
  setInputUrl,
  onScan,
  onClear,
  isScanning = false,
  incomingCandidate = null,
  onDismissIncomingCandidate,
  variant = 'console',
}: UrlInputSectionProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const isInputEmpty = !inputUrl.trim();

  const [isReadingClipboard, setIsReadingClipboard] = useState(false);
  const [detectedCandidate, setDetectedCandidate] = useState<DetectedCandidate | null>(null);
  const [selectedCandidateUrl, setSelectedCandidateUrl] = useState<string>('');
  const [noticeMessage, setNoticeMessage] = useState<NoticeState | null>(null);
  const [showMobileShareTip, setShowMobileShareTip] = useState(true);

  useEffect(() => {
    if (incomingCandidate) {
      setDetectedCandidate(incomingCandidate);
      setSelectedCandidateUrl(incomingCandidate.primaryUrl);
    }
  }, [incomingCandidate]);

  useEffect(() => {
    if (detectedCandidate) {
      setSelectedCandidateUrl(detectedCandidate.primaryUrl);
    }
  }, [detectedCandidate]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' && !isInputEmpty && !isScanning) {
      e.preventDefault();
      onScan();
    }
  };

  const handleClear = () => {
    onClear();
    setDetectedCandidate(null);
    setNoticeMessage(null);
    if (onDismissIncomingCandidate) {
      onDismissIncomingCandidate();
    }
    if (inputRef.current) {
      inputRef.current.focus();
    }
  };

  const handleSelectSample = (sampleUrl: string) => {
    setInputUrl(sampleUrl);
    setDetectedCandidate(null);
    setNoticeMessage(null);
    if (onDismissIncomingCandidate) {
      onDismissIncomingCandidate();
    }
    if (inputRef.current) {
      inputRef.current.focus();
    }
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const pastedText = e.clipboardData?.getData('text') || '';
    if (!pastedText.trim()) return;

    const extracted = extractUrlsFromText(pastedText);
    if (extracted.urls.length > 0 && extracted.primaryUrl) {
      e.preventDefault();
      setInputUrl(extracted.primaryUrl);
      setDetectedCandidate({
        urls: extracted.urls,
        primaryUrl: extracted.primaryUrl,
        source: 'paste',
      });
      setNoticeMessage(null);
    }
  };

  const handleCheckClipboard = async () => {
    setIsReadingClipboard(true);
    setNoticeMessage(null);
    try {
      const result = await readClipboardSafely();
      if (result.status === 'success' && result.primaryUrl) {
        setDetectedCandidate({
          urls: result.urls,
          primaryUrl: result.primaryUrl,
          source: 'button',
        });
      } else {
        setNoticeMessage({
          type: result.status === 'denied' ? 'denied' : 'info',
          text: result.message,
        });
      }
    } finally {
      setIsReadingClipboard(false);
    }
  };

  const handleConfirmScan = () => {
    if (!selectedCandidateUrl) return;
    setInputUrl(selectedCandidateUrl);
    onScan(selectedCandidateUrl);
    setDetectedCandidate(null);
    setNoticeMessage(null);
    if (onDismissIncomingCandidate) {
      onDismissIncomingCandidate();
    }
  };

  const handlePasteToInputOnly = () => {
    if (!selectedCandidateUrl) return;
    setInputUrl(selectedCandidateUrl);
    setDetectedCandidate(null);
    setNoticeMessage(null);
    if (onDismissIncomingCandidate) {
      onDismissIncomingCandidate();
    }
    if (inputRef.current) {
      inputRef.current.focus();
    }
  };

  const handleDismissCandidate = () => {
    setDetectedCandidate(null);
    if (onDismissIncomingCandidate) {
      onDismissIncomingCandidate();
    }
  };

  const candidateCard = detectedCandidate && (
    <div
      className="mt-gutter-md p-gutter-lg rounded bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-primary dark:border-dark-primary flex flex-col gap-gutter-md"
      role="region"
      aria-label="Pre-Scan Safety Confirmation"
    >
      <div className="flex items-start justify-between gap-gutter-md">
        <div className="flex items-center gap-gutter-sm font-title text-title-sm text-light-primary dark:text-dark-primary">
          <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
            {detectedCandidate.source === 'share'
              ? 'share'
              : detectedCandidate.source === 'button'
              ? 'content_paste_search'
              : 'gpp_maybe'}
          </span>
          <span>
            {detectedCandidate.source === 'share'
              ? 'Confirm Shared Mobile Link'
              : detectedCandidate.source === 'button'
              ? 'Confirm Clipboard Link Scan'
              : 'Pre-Scan Safety Confirmation'}
          </span>
        </div>
        <button
          type="button"
          onClick={handleDismissCandidate}
          className="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface p-gutter-xs rounded-sm transition-colors cursor-pointer"
          aria-label="Dismiss confirmation"
        >
          <span className="material-symbols-outlined text-[18px]" aria-hidden="true">close</span>
        </button>
      </div>

      <div className="p-gutter-md rounded-sm bg-amber-50 dark:bg-warning-container/40 border border-light-secondary/40 dark:border-warning/60 text-light-secondary dark:text-on-warning-container text-body-sm flex items-start gap-gutter-sm">
        <span className="material-symbols-outlined text-[18px] shrink-0 mt-0.5" aria-hidden="true">warning</span>
        <span className="font-medium">Don&apos;t open an unfamiliar link yet. Scan it first to check for potential security risks.</span>
      </div>

      <p className="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
        {detectedCandidate.source === 'share'
          ? 'A web link was received via your mobile share sheet. Confirm below before starting a scan (links are never visited automatically):'
          : detectedCandidate.source === 'button'
          ? 'A web link was detected in your clipboard. Confirm below before starting a scan (links are never visited automatically):'
          : 'A web link was detected in your pasted input. Confirm below before starting a scan (links are never visited automatically):'}
      </p>

      {detectedCandidate.urls.length > 1 && (
        <div className="flex flex-col gap-gutter-xs">
          <span className="font-label text-label-sm text-light-on-surface dark:text-dark-on-surface">
            Found {detectedCandidate.urls.length} links. Select link to scan:
          </span>
          <div className="space-y-1.5 max-h-36 overflow-y-auto">
            {detectedCandidate.urls.map((u, i) => (
              <label
                key={i}
                className={`flex items-center gap-gutter-sm p-gutter-sm rounded-sm font-mono text-mono-sm border cursor-pointer transition-colors ${
                  selectedCandidateUrl === u
                    ? 'bg-light-surface-container-high dark:bg-dark-surface-container-high border-light-primary dark:border-dark-primary text-light-on-surface dark:text-dark-on-surface'
                    : 'bg-light-surface-container-low dark:bg-dark-surface-container-low border-light-outline-variant dark:border-dark-outline-variant text-light-on-surface-variant dark:text-dark-on-surface-variant'
                }`}
              >
                <input
                  type="radio"
                  name="selectedCandidateUrl"
                  checked={selectedCandidateUrl === u}
                  onChange={() => setSelectedCandidateUrl(u)}
                />
                <span className="truncate">{u}</span>
              </label>
            ))}
          </div>
        </div>
      )}

      {detectedCandidate.urls.length === 1 && (
        <div className="p-gutter-sm bg-light-surface-container-low dark:bg-dark-surface-container-low rounded-sm border border-light-outline-variant dark:border-dark-outline-variant font-mono text-mono-sm text-light-primary dark:text-dark-primary break-all select-all">
          {selectedCandidateUrl}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-gutter-sm">
        <button
          type="button"
          onClick={handleConfirmScan}
          aria-label="Scan This Link"
          className="inline-flex items-center gap-gutter-xs px-gutter-lg py-gutter-sm rounded bg-light-primary dark:bg-dark-primary text-light-on-primary dark:text-dark-on-primary font-label text-label-lg border border-light-primary dark:border-dark-primary hover:bg-light-primary-container dark:hover:bg-dark-primary-container hover:text-light-on-primary-container dark:hover:text-dark-on-primary-container transition-colors transition-transform duration-state-change active:scale-[0.98] cursor-pointer"
        >
          <span className="material-symbols-outlined text-[16px]" aria-hidden="true">radar</span>
          <span>Scan This Link</span>
        </button>
        <button
          type="button"
          onClick={handlePasteToInputOnly}
          aria-label="Keep in Input"
          className="inline-flex items-center gap-gutter-xs px-gutter-md py-gutter-sm rounded bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary transition-colors cursor-pointer"
        >
          <span className="material-symbols-outlined text-[16px]" aria-hidden="true">link</span>
          <span>Keep in Input</span>
        </button>
        <button
          type="button"
          onClick={handleDismissCandidate}
          aria-label="Cancel"
          className="px-gutter-md py-gutter-sm rounded font-label text-label-lg text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface transition-colors cursor-pointer"
        >
          Cancel
        </button>
      </div>
    </div>
  );

  const noticeBanner = noticeMessage && (
    <div className="mt-gutter-md p-gutter-md rounded-sm bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant flex items-start justify-between gap-gutter-md">
      <div className="flex items-start gap-gutter-sm font-body text-body-sm text-light-on-surface dark:text-dark-on-surface">
        <span
          className={`material-symbols-outlined text-[18px] shrink-0 ${
            noticeMessage.type === 'denied'
              ? 'text-light-secondary dark:text-warning'
              : 'text-light-primary dark:text-dark-primary'
          }`}
          aria-hidden="true"
        >
          info
        </span>
        <span>{noticeMessage.text}</span>
      </div>
      <button
        type="button"
        onClick={() => setNoticeMessage(null)}
        className="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface p-0.5 rounded-sm transition-colors cursor-pointer"
        aria-label="Dismiss notice"
      >
        <span className="material-symbols-outlined text-[16px]" aria-hidden="true">close</span>
      </button>
    </div>
  );

  if (variant === 'command-bar') {
    return (
      <section
        aria-labelledby="command-bar-url-label"
        className="border-b border-light-outline-variant dark:border-dark-outline-variant bg-light-surface-container-low dark:bg-dark-surface-container-low transition-colors duration-surface-enter ease-surface-enter"
      >
        <div className="max-w-[1440px] mx-auto px-gutter-lg sm:px-page-margin py-gutter-md">
          <div className="flex flex-col lg:flex-row items-stretch lg:items-center gap-gutter-md">
            <label id="command-bar-url-label" htmlFor="workbench-url-input" className="sr-only">
              Target URL
            </label>
            <div className="flex-1 relative flex items-center">
              <span
                aria-hidden="true"
                className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary absolute left-3 pointer-events-none"
              >
                link
              </span>
              <input
                id="workbench-url-input"
                ref={inputRef}
                type="text"
                aria-label="Target URL"
                value={inputUrl}
                onChange={(e) => setInputUrl(e.target.value)}
                onKeyDown={handleKeyDown}
                onPaste={handlePaste}
                placeholder="Paste a suspicious URL or message snippet..."
                autoComplete="off"
                spellCheck="false"
                className="w-full bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant focus:border-light-primary dark:focus:border-dark-primary focus:ring-1 focus:ring-light-primary dark:focus:ring-dark-primary rounded pl-10 pr-gutter-md py-gutter-sm font-mono text-mono-md text-light-on-surface dark:text-dark-on-surface placeholder:text-light-outline dark:placeholder:text-dark-outline outline-none transition-colors duration-state-change"
              />
            </div>

            <div className="grid grid-cols-3 sm:flex sm:flex-wrap items-center gap-gutter-xs sm:gap-gutter-sm shrink-0">
              <button
                id="scan-link-btn"
                type="button"
                onClick={() => onScan()}
                disabled={isInputEmpty || isScanning}
                aria-label="Scan Link"
                className={`inline-flex items-center justify-center gap-gutter-xs sm:gap-gutter-sm px-gutter-sm sm:px-gutter-lg py-gutter-sm rounded font-label text-label-sm sm:text-label-lg border transition-colors transition-transform duration-state-change ease-state-change whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary ${
                  isInputEmpty || isScanning
                    ? 'bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-outline dark:text-dark-outline border-light-outline-variant dark:border-dark-outline-variant cursor-not-allowed'
                    : 'bg-light-primary dark:bg-dark-primary text-light-on-primary dark:text-dark-on-primary border-light-primary dark:border-dark-primary hover:bg-light-primary-container dark:hover:bg-dark-primary-container hover:text-light-on-primary-container dark:hover:text-dark-on-primary-container active:scale-[0.98] cursor-pointer'
                }`}
              >
                <span className="material-symbols-outlined text-[16px] sm:text-[18px]" aria-hidden="true">
                  {isScanning ? 'sync' : 'radar'}
                </span>
                <span>{isScanning ? 'Scanning...' : 'Scan Link'}</span>
              </button>

              <button
                type="button"
                onClick={handleCheckClipboard}
                disabled={isScanning || isReadingClipboard}
                aria-label="Check Clipboard for URL"
                className="inline-flex items-center justify-center gap-gutter-xs sm:gap-gutter-sm px-gutter-sm sm:px-gutter-md py-gutter-sm rounded bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm sm:text-label-lg border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary transition-colors transition-transform duration-state-change ease-state-change active:scale-[0.98] whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary cursor-pointer"
              >
                <span className="material-symbols-outlined text-[16px] sm:text-[18px] text-light-primary dark:text-dark-primary" aria-hidden="true">
                  content_paste_search
                </span>
                <span className="sm:hidden">{isReadingClipboard ? 'Reading...' : 'Clipboard'}</span>
                <span className="hidden sm:inline">{isReadingClipboard ? 'Checking...' : 'Check Clipboard'}</span>
              </button>

              <button
                type="button"
                onClick={handleClear}
                aria-label="Clear URL input"
                className="inline-flex items-center justify-center gap-gutter-xs sm:gap-gutter-sm px-gutter-sm sm:px-gutter-md py-gutter-sm rounded bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-sm sm:text-label-lg border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary transition-colors transition-transform duration-state-change ease-state-change active:scale-[0.98] whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary cursor-pointer"
              >
                <span>Clear</span>
              </button>
            </div>
          </div>
          {candidateCard}
          {noticeBanner}
        </div>
      </section>
    );
  }

  return (
    <section
      aria-labelledby="console-heading"
      className="bg-light-surface-container-low dark:bg-dark-surface-container-low border border-light-outline-variant dark:border-dark-outline-variant rounded p-gutter-lg sm:p-gutter-xl flex flex-col gap-gutter-lg transition-colors duration-surface-enter"
    >
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-gutter-md">
        <div>
          <h2
            id="console-heading"
            className="font-display text-display-lg-mobile sm:text-display-lg text-light-on-surface dark:text-dark-on-surface text-balance"
          >
            Inspect a suspicious link before opening it
          </h2>
          <p className="font-body text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant max-w-prose mt-gutter-xs text-pretty">
            Paste a raw URL or entire WhatsApp, SMS, Telegram, or email message. Links are parsed locally and never visited from your browser.
          </p>
        </div>
        <span className="font-mono text-mono-sm text-light-primary dark:text-dark-primary border border-light-outline-variant dark:border-dark-outline-variant bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest px-gutter-md py-gutter-xs rounded-sm shrink-0 self-start md:self-auto">
          Zero-Click Isolation
        </span>
      </div>

      {/* Input & Action Row */}
      <div className="flex flex-col lg:flex-row items-stretch lg:items-center gap-gutter-md">
        <div className="flex-1 relative flex items-center">
          <span
            aria-hidden="true"
            className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary absolute left-3 pointer-events-none"
          >
            link
          </span>
          <input
            id="url-input"
            ref={inputRef}
            type="text"
            aria-label="Paste a suspicious URL or message"
            placeholder="Paste a suspicious URL or message snippet..."
            value={inputUrl}
            onChange={(e) => setInputUrl(e.target.value)}
            onKeyDown={handleKeyDown}
            onPaste={handlePaste}
            autoComplete="off"
            spellCheck="false"
            className="w-full bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant focus:border-light-primary dark:focus:border-dark-primary focus:ring-1 focus:ring-light-primary dark:focus:ring-dark-primary rounded pl-10 pr-gutter-md py-gutter-md font-mono text-mono-md text-light-on-surface dark:text-dark-on-surface placeholder:text-light-outline dark:placeholder:text-dark-outline outline-none transition-colors duration-state-change"
          />
        </div>

        <div className="flex flex-wrap items-center gap-gutter-sm shrink-0">
          <button
            type="button"
            onClick={() => onScan()}
            disabled={isInputEmpty || isScanning}
            aria-label="Scan Link"
            className={`inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-gutter-md rounded font-label text-label-lg border transition-colors transition-transform duration-state-change ease-state-change whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary ${
              isInputEmpty || isScanning
                ? 'bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-outline dark:text-dark-outline border-light-outline-variant dark:border-dark-outline-variant cursor-not-allowed'
                : 'bg-light-primary dark:bg-dark-primary text-light-on-primary dark:text-dark-on-primary border-light-primary dark:border-dark-primary hover:bg-light-primary-container dark:hover:bg-dark-primary-container hover:text-light-on-primary-container dark:hover:text-dark-on-primary-container active:scale-[0.98] cursor-pointer'
            }`}
          >
            <span className="material-symbols-outlined text-[18px]" aria-hidden="true">
              {isScanning ? 'sync' : 'radar'}
            </span>
            <span>{isScanning ? 'Scanning...' : 'Scan Link'}</span>
          </button>

          <button
            type="button"
            onClick={handleCheckClipboard}
            disabled={isScanning || isReadingClipboard}
            aria-label="Check Clipboard for URL"
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-gutter-md rounded bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary transition-colors transition-transform duration-state-change ease-state-change active:scale-[0.98] whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary cursor-pointer"
          >
            <span className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary" aria-hidden="true">
              content_paste_search
            </span>
            <span>{isReadingClipboard ? 'Checking...' : 'Check Clipboard'}</span>
          </button>

          <button
            type="button"
            onClick={handleClear}
            aria-label="Clear URL input"
            className="inline-flex items-center justify-center gap-gutter-sm px-gutter-lg py-gutter-md rounded bg-light-surface-container-high dark:bg-dark-surface-container-high text-light-on-surface dark:text-dark-on-surface font-label text-label-lg border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary transition-colors transition-transform duration-state-change ease-state-change active:scale-[0.98] whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-light-primary dark:focus-visible:ring-dark-primary cursor-pointer"
          >
            <span>Clear</span>
          </button>
        </div>
      </div>

      {candidateCard}
      {noticeBanner}

      {showMobileShareTip && (
        <div className="p-gutter-md rounded-sm bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant flex items-start justify-between gap-gutter-md font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
          <div className="flex items-start gap-gutter-sm">
            <span className="material-symbols-outlined text-[18px] text-light-primary dark:text-dark-primary shrink-0 mt-0.5" aria-hidden="true">
              share
            </span>
            <div>
              <span className="font-semibold text-light-on-surface dark:text-dark-on-surface">Mobile Share Sheet Support: </span>
              <span>
                On Android browsers (Chrome, Edge), tap <span className="font-medium text-light-on-surface dark:text-dark-on-surface">Install App</span> or <span className="font-medium text-light-on-surface dark:text-dark-on-surface">Add to Home Screen</span> to share suspicious links directly from WhatsApp, SMS, or Telegram.
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setShowMobileShareTip(false)}
            className="text-light-on-surface-variant dark:text-dark-on-surface-variant hover:text-light-on-surface dark:hover:text-dark-on-surface p-0.5 rounded-sm transition-colors cursor-pointer"
            aria-label="Dismiss mobile share tip"
          >
            <span className="material-symbols-outlined text-[16px]" aria-hidden="true">close</span>
          </button>
        </div>
      )}

      {/* Sample Test Vectors */}
      <div className="pt-gutter-md border-t border-light-outline-variant dark:border-dark-outline-variant flex flex-col gap-gutter-sm">
        <span className="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">
          Sample Attack Vectors (Click to Load)
        </span>
        <div className="flex flex-wrap gap-gutter-sm">
          {SAMPLE_URLS.map((sample) => (
            <button
              key={sample.label}
              type="button"
              onClick={() => handleSelectSample(sample.url)}
              title={`Click to load: ${sample.url}`}
              className={`px-gutter-md py-gutter-xs rounded-sm bg-light-surface-container-lowest dark:bg-dark-surface-container-lowest border border-light-outline-variant dark:border-dark-outline-variant hover:border-light-primary dark:hover:border-dark-primary font-mono text-mono-sm transition-colors transition-transform duration-state-change ease-state-change active:scale-[0.98] cursor-pointer ${
                sample.isClean
                  ? 'text-light-primary dark:text-success'
                  : 'text-light-on-surface dark:text-dark-on-surface'
              }`}
            >
              <span>{sample.label}</span>
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}
