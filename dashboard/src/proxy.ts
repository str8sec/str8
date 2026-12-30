import { NextResponse, type NextRequest } from 'next/server';

const DEFAULT_INSTALLER_HOST = 'soar-agent.raviarnan.dev';

const ALLOWED_INSTALLER_API_PATHS = [
  '/api/config/public',
  '/api/enroll/script',
  '/api/enroll/script/',
  '/api/enroll/request',
  '/api/enroll/status',
  '/api/update/script',
  '/api/update/script/',
  '/api/installer/download/',
  '/api/installer/checksum/',
  '/api/heartbeat',
  '/api/commands/ack',
  '/api/scan-result',
  '/api/agent/webhook/',
];

function normalizeHost(raw: string): string {
  return raw.trim().replace(/:\d+$/, '').toLowerCase();
}

function parseHostnameFromUrl(raw?: string): string {
  const value = (raw ?? '').trim();
  if (!value) return '';
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function getInstallerHosts(): Set<string> {
  const hosts = new Set<string>();
  const configured = (process.env.INSTALLER_HOSTS ?? '')
    .split(',')
    .map((entry) => normalizeHost(entry))
    .filter(Boolean);
  for (const host of configured) {
    hosts.add(host);
  }
  const enrollHost = parseHostnameFromUrl(process.env.PUBLIC_ENROLL_URL);
  const soarHost = parseHostnameFromUrl(process.env.PUBLIC_SOAR_URL);
  if (enrollHost && enrollHost !== soarHost) {
    hosts.add(enrollHost);
  }
  if (hosts.size === 0) {
    hosts.add(DEFAULT_INSTALLER_HOST);
  }
  return hosts;
}

function extractCandidateHostnames(request: NextRequest): string[] {
  const candidates: string[] = [];
  const pushHeader = (raw: string | null) => {
    if (!raw) return;
    for (const part of raw.split(',')) {
      const host = normalizeHost(part);
      if (host) candidates.push(host);
    }
  };
  pushHeader(request.headers.get('host'));
  pushHeader(request.headers.get('x-forwarded-host'));
  const nextHost = normalizeHost(request.nextUrl.hostname || '');
  if (nextHost) candidates.push(nextHost);
  return candidates;
}

export function proxy(request: NextRequest) {
  const installerHosts = getInstallerHosts();
  const candidates = extractCandidateHostnames(request);
  if (!candidates.some((host) => installerHosts.has(host))) {
    return NextResponse.next();
  }

  const { pathname } = request.nextUrl;

  if (
    pathname.startsWith('/_next/') ||
    pathname.startsWith('/images/') ||
    pathname === '/favicon.ico' ||
    pathname === '/icon.png' ||
    pathname === '/robots.txt'
  ) {
    return NextResponse.next();
  }

  if (pathname.startsWith('/api/')) {
    const allowed =
      (pathname === '/api/commands' && request.method === 'GET') ||
      ALLOWED_INSTALLER_API_PATHS.some((entry) =>
        entry.endsWith('/') ? pathname.startsWith(entry) : pathname === entry
      );
    if (allowed) {
      return NextResponse.next();
    }
    return NextResponse.json(
      { error: 'This endpoint is not available on the installer host' },
      { status: 404 }
    );
  }

  if (pathname === '/install') {
    return NextResponse.next();
  }

  if (pathname === '/') {
    const url = request.nextUrl.clone();
    url.pathname = '/install';
    return NextResponse.rewrite(url);
  }

  const redirectUrl = request.nextUrl.clone();
  redirectUrl.pathname = '/';
  redirectUrl.search = '';
  return NextResponse.redirect(redirectUrl);
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|images/).*)'],
};
