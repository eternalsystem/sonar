/**
 * Returns the API base URL.
 * If NUXT_PUBLIC_API_URL is set explicitly (non-localhost), use it.
 * Otherwise resolve dynamically from the browser's current hostname
 * so it works whether accessed via localhost or a remote IP.
 */
export function useApiUrl(): string {
  const config = useRuntimeConfig();
  const configured = config.public.apiUrl as string;

  // In SSR context or if explicitly overridden with a real hostname, use as-is
  if (typeof window === "undefined") return configured;

  // If the configured URL uses localhost but the browser is on a different host,
  // replace localhost with the actual hostname so the request reaches the server.
  const configuredUrl = new URL(configured);
  if (
    configuredUrl.hostname === "localhost" ||
    configuredUrl.hostname === "127.0.0.1"
  ) {
    const browserHost = window.location.hostname;
    if (browserHost !== "localhost" && browserHost !== "127.0.0.1") {
      configuredUrl.hostname = browserHost;
      return configuredUrl.toString().replace(/\/$/, "");
    }
  }

  return configured.replace(/\/$/, "");
}
