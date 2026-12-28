/** The documented nginx configuration that signs people in and adds the token. */
export const PROXY_RECIPE_URL =
  "https://github.com/Polycentric-Labs/evidentia/blob/main/docs/air-gapped.md#several-people-behind-nginx";

/** Whether `hostname`, as the browser spells it, is this computer. */
export function isLoopbackHost(hostname: string): boolean {
  return (
    /^(.+\.)?localhost$/.test(hostname) ||
    /^127(\.\d+){3}$/.test(hostname) ||
    hostname === "[::1]"
  );
}

/** Whether a request to this page's server crosses a network that others can read. */
export function sendsInClear({
  protocol,
  hostname,
}: Pick<Location, "protocol" | "hostname">): boolean {
  return protocol !== "https:" && !isLoopbackHost(hostname);
}
