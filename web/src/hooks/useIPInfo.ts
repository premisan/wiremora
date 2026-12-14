import { useEffect, useState } from 'react';
import { api, isPublicIP } from '../api';
import type { IPInfo } from '../types';

const MAX_CLIENT_CACHE = 512;
const DEBOUNCE_MS = 120;

const clientCache = new Map<string, IPInfo>();

function cacheSet(ip: string, info: IPInfo) {
  if (clientCache.size >= MAX_CLIENT_CACHE) {
    const oldestKey = clientCache.keys().next().value;
    if (oldestKey !== undefined) {
      clientCache.delete(oldestKey);
    }
  }
  clientCache.set(ip, info);
}

export interface UseIPInfoResult {
  info: IPInfo | null;
  loading: boolean;
  isPublic: boolean;
}

/**
 * On-demand single-IP lookup hook.
 * - Immediately skips non-public IPs without any network traffic.
 * - Serves cached entries synchronously without flicker.
 * - Debounces rapid selection changes and aborts stale in-flight requests.
 */
export function useIPInfo(rawIp?: string | null): UseIPInfoResult {
  const ip = (rawIp || '').trim();
  const pub = isPublicIP(ip);
  const cached = pub ? clientCache.get(ip) ?? null : null;

  const [fetched, setFetched] = useState<{ ip: string; info: IPInfo | null }>({
    ip: '',
    info: null,
  });
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!pub || !ip) {
      setLoading(false);
      return;
    }
    if (clientCache.has(ip)) {
      setLoading(false);
      return;
    }

    let cancelled = false;
    const controller = new AbortController();
    setLoading(true);

    const timer = window.setTimeout(() => {
      api
        .getIPInfo(ip, controller.signal)
        .then((res) => {
          if (cancelled) return;
          cacheSet(ip, res);
          setFetched({ ip, info: res });
          setLoading(false);
        })
        .catch(() => {
          if (cancelled) return;
          setFetched({ ip, info: null });
          setLoading(false);
        });
    }, DEBOUNCE_MS);

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [ip, pub]);

  if (!pub) {
    return { info: null, loading: false, isPublic: false };
  }
  if (cached) {
    return { info: cached, loading: false, isPublic: true };
  }
  const info = fetched.ip === ip ? fetched.info : null;
  return { info, loading, isPublic: true };
}
