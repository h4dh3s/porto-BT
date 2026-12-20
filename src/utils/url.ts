export function withBase(pathOrUrl: string, base: string = import.meta.env.BASE_URL): string {
  if (/^(https?:\/\/|mailto:|#)/i.test(pathOrUrl)) {
    return pathOrUrl;
  }
  const normalizedBase = base.endsWith('/') ? base : `${base}/`;
  const cleanPath = pathOrUrl.replace(/^\/+/, '');
  return `${normalizedBase}${cleanPath}`;
}
