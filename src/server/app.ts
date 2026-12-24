import express, { Request, Response, NextFunction } from 'express';
import {
  validateThreatCheckUrl,
  createRateLimiter,
  querySafeBrowsing,
} from './safeBrowsing.js';
import { performFullRecon, DnsResolverInterface } from './dnsRecon.js';
import { inspectRedirectChain, HttpRequester } from './redirectInspector.js';
import {
  captureWebsiteScreenshot,
  FetchFunction,
  ScreenshotHostResolver,
} from './screenshotService.js';
import { correlateThreatIntelligence } from './correlationEngine.js';
import { ThreatProvider } from './threatProviders/index.js';

/**
 * Normalize malformed JSON errors from Express/body-parser and serverless
 * platform request parsing. Vercel can surface an Error("Invalid JSON")
 * without the status/type metadata normally attached by body-parser.
 */
export function isMalformedJsonError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;

  const candidate = error as {
    message?: unknown;
    status?: unknown;
    statusCode?: unknown;
    type?: unknown;
  };

  return (
    candidate.status === 400 ||
    candidate.statusCode === 400 ||
    candidate.type === 'entity.parse.failed' ||
    error instanceof SyntaxError ||
    (typeof candidate.message === 'string' &&
      candidate.message.trim().toLowerCase() === 'invalid json')
  );
}

export interface ApiRouterOptions {
  safeBrowsingFetch?: typeof fetch;
  reconResolver?: DnsResolverInterface;
  reconFetch?: typeof fetch;
  redirectResolver?: DnsResolverInterface;
  redirectRequester?: HttpRequester;
  screenshotFetch?: FetchFunction;
  screenshotResolver?: ScreenshotHostResolver;
  disableRateLimiting?: boolean;
  threatIntelProviders?: ThreatProvider[];
  threatIntelFetch?: typeof fetch;
}

export function createApiRouter(options?: ApiRouterOptions): express.Router {
  const router = express.Router();

  // Rate limiter for reconnaissance and threat checks: max 60 requests per minute per IP
  const threatCheckRateLimiter = options?.disableRateLimiting
    ? ((_req: Request, _res: Response, next: NextFunction) => next())
    : createRateLimiter(60, 60000);

  // Dedicated rate limiter for visual previews: max 15 requests per minute per IP
  const screenshotRateLimiter = options?.disableRateLimiting
    ? ((_req: Request, _res: Response, next: NextFunction) => next())
    : createRateLimiter(15, 60000);

  // Unconditional no-store cache control for all API endpoints
  router.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  // 0. GET /: Service index / endpoint discovery
  router.get('/', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      status: 'ok',
      service: 'fraud-link-detector-api',
      endpoints: [
        '/api/health',
        '/api/threat-check',
        '/api/threat-intel',
        '/api/recon',
        '/api/redirect-chain',
        '/api/screenshot',
      ],
    });
  });

  // 1. GET /health: Service status endpoint
  router.get('/health', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      status: 'ok',
      service: 'fraud-link-detector-api',
    });
  });

  // 2. POST /threat-check: Google Safe Browsing integration endpoint
  router.post(
    '/threat-check',
    threatCheckRateLimiter,
    async (req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Cache-Control', 'no-store');
      try {
        const validation = validateThreatCheckUrl(req.body?.url);
        if (!validation.valid || !validation.sanitizedUrl) {
          res.status(validation.status || 400).json({
            error: validation.error || 'Invalid URL provided.',
          });
          return;
        }

        // Read API key exclusively from server-side environment variable
        const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;

        const result = await querySafeBrowsing(
          validation.sanitizedUrl,
          apiKey,
          options?.safeBrowsingFetch
        );
        res.status(result.status).json(result.body);
      } catch (err) {
        next(err);
      }
    }
  );

  // 3. POST /recon: DNS and RDAP Domain Reconnaissance endpoint
  router.post(
    '/recon',
    threatCheckRateLimiter,
    async (req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Cache-Control', 'no-store');
      try {
        const validation = validateThreatCheckUrl(req.body?.url);
        if (!validation.valid || !validation.sanitizedUrl) {
          res.status(validation.status || 400).json({
            error: validation.error || 'Invalid URL provided.',
          });
          return;
        }

        const parsed = new URL(validation.sanitizedUrl);
        const reconResult = await performFullRecon(
          parsed.hostname,
          options?.reconResolver,
          options?.reconFetch
        );
        res.status(200).json(reconResult);
      } catch (err) {
        next(err);
      }
    }
  );

  // 4. POST /redirect-chain: Hop-by-hop secure redirect inspection endpoint
  router.post(
    '/redirect-chain',
    threatCheckRateLimiter,
    async (req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Cache-Control', 'no-store');
      try {
        const validation = validateThreatCheckUrl(req.body?.url);
        if (!validation.valid || !validation.sanitizedUrl) {
          res.status(validation.status || 400).json({
            error: validation.error || 'Invalid URL provided.',
          });
          return;
        }

        const chainResult = await inspectRedirectChain(validation.sanitizedUrl, {
          dnsResolver: options?.redirectResolver,
          httpRequester: options?.redirectRequester,
        });
        res.status(200).json(chainResult);
      } catch (err) {
        next(err);
      }
    }
  );

  // 5. POST /screenshot: Ephemeral isolated website screenshot preview endpoint
  router.post(
    '/screenshot',
    screenshotRateLimiter,
    async (req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Cache-Control', 'no-store');
      try {
        const apiKey = process.env.SCREENSHOT_API_KEY;
        const result = await captureWebsiteScreenshot(
          req.body?.url,
          apiKey,
          options?.screenshotFetch,
          options?.screenshotResolver
        );
        res.status(result.status).json(result.body);
      } catch (err) {
        next(err);
      }
    }
  );

  // 6. POST /threat-intel: Multi-source threat intelligence correlation endpoint
  router.post(
    '/threat-intel',
    threatCheckRateLimiter,
    async (req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Cache-Control', 'no-store');
      try {
        const validation = validateThreatCheckUrl(req.body?.url);
        if (!validation.valid || !validation.sanitizedUrl) {
          res.status(validation.status || 400).json({
            error: validation.error || 'Invalid URL provided.',
          });
          return;
        }

        const parsed = new URL(validation.sanitizedUrl);
        // Start DNS/RDAP reconnaissance before provider checks so both run concurrently.
        // The promise is shared with the response; the browser no longer needs a second /recon request.
        const reconPromise = performFullRecon(
          parsed.hostname,
          options?.reconResolver,
          options?.reconFetch
        ).catch(() => null);

        const report = await correlateThreatIntelligence(validation.sanitizedUrl, {
          providers: options?.threatIntelProviders,
          fetchFn: options?.threatIntelFetch,
          reconDataPromise: reconPromise,
        });

        res.status(200).json({ ...report, reconData: await reconPromise });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}

export function createApp(options?: ApiRouterOptions): express.Express {
  const app = express();

  // Do not disclose the Express framework through the X-Powered-By response header.
  app.disable('x-powered-by');

  // Configure reverse proxy trust: configurable via TRUST_PROXY env var
  // Never trust forwarded headers unless the deployment explicitly configures its proxy.
  const rawTrustProxy = (process.env.TRUST_PROXY ?? 'false').trim();
  const normalizedTrustProxy = rawTrustProxy.toLowerCase();
  if (normalizedTrustProxy === '' || normalizedTrustProxy === 'false' || normalizedTrustProxy === '0') {
    app.set('trust proxy', false);
  } else if (normalizedTrustProxy === 'true') {
    console.warn('TRUST_PROXY=true trusts all proxy hops; prefer an explicit hop count (e.g. TRUST_PROXY=1) behind a known reverse proxy.');
    app.set('trust proxy', true);
  } else if (/^\d+$/.test(rawTrustProxy)) {
    app.set('trust proxy', Number(rawTrustProxy));
  } else if (/^-?\d+(\.\d+)?$/.test(rawTrustProxy) || normalizedTrustProxy === 'infinity' || normalizedTrustProxy === 'nan') {
    console.error('Invalid numeric TRUST_PROXY value; defaulting to false.');
    app.set('trust proxy', false);
  } else {
    app.set('trust proxy', rawTrustProxy);
  }

  // Global security headers
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'sha256-EkzpyoHFjR9PbR01bwhWTLbVCbvGdvAnzhZZuBTKsLM='; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'"
    );
    next();
  });

  // Basic JSON body parsing with strict size limit
  app.use(express.json({ limit: '100kb' }));

  // Routing & URL normalization middleware:
  // 1. Natural routing: Under Vercel catch-all (api/[...route].ts) and standalone Node.js,
  //    Express naturally receives full pathnames like '/api/health', '/api/threat-check', etc.
  // 2. Prefix normalization: If a proxy or orchestrator stripped the '/api' prefix (e.g. delivering
  //    '/health' instead of '/api/health'), normalize req.url to start with '/api'.
  // 3. Defensive fallback: If an upstream reverse proxy collapsed req.url to '/api' or '/api/',
  //    defensively check if 'x-vercel-original-url' or 'x-matched-path' provides the subpath.
  const knownEndpoints = ['/health', '/threat-check', '/threat-intel', '/recon', '/redirect-chain', '/screenshot'];
  app.use((req: Request, _res: Response, next: NextFunction) => {
    // 1. Natural path preservation: If req.url is already an /api/ path, preserve as-is
    if (req.url.startsWith('/api/')) {
      return next();
    }

    // 2. Prefix normalization: If path is a known endpoint without /api prefix, normalize
    if (knownEndpoints.some((ep) => req.url === ep || req.url.startsWith(`${ep}?`))) {
      req.url = `/api${req.url}`;
      return next();
    }

    // 3. Defensive fallback: If an upstream proxy collapsed req.url to /api or /api/, recover subpath
    if (req.url === '/api' || req.url === '/api/') {
      const originalUrl =
        (req.headers['x-vercel-original-url'] as string | undefined) ||
        (req.headers['x-matched-path'] as string | undefined);

      if (
        typeof originalUrl === 'string' &&
        originalUrl.startsWith('/api/') &&
        !originalUrl.includes('..') &&
        !originalUrl.includes('\\') &&
        knownEndpoints.some((ep) => originalUrl === `/api${ep}` || originalUrl.startsWith(`/api${ep}?`))
      ) {
        req.url = originalUrl;
      }
    }

    next();
  });

  // Mount API router strictly once at '/api'
  const apiRouter = createApiRouter(options);
  app.use('/api', apiRouter);
  app.use('/api', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Centralized safe error handler (prevents leaking internal stack traces or secrets)
  app.use(
    (
      err: Error & { status?: number; type?: string },
      _req: Request,
      res: Response,
      _next: NextFunction
    ) => {
      res.setHeader('Cache-Control', 'no-store');
      if (err.status === 413 || err.type === 'entity.too.large') {
        res.status(413).json({ error: 'Request body exceeds the 100 KB limit.' });
        return;
      }

      if (isMalformedJsonError(err)) {
        res.status(400).json({
          error: 'Malformed JSON payload.',
        });
        return;
      }

      console.error('Unhandled server error:', err.message);
      res.status(500).json({
        error: 'Internal Server Error',
      });
    }
  );

  return app;
}

export const app = createApp();
