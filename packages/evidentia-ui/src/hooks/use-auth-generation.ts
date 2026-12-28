import { useSession } from "@/hooks/use-session";
import type { HealthResponse } from "@/types/api";

/**
 * A key that changes when what this browser may do has changed, and only then.
 *
 * Work that must not outlive a change of access is keyed on it. The time of the last
 * health answer is no such key, because the poll moves it every 15 seconds.
 */
export function useAuthGeneration(health: HealthResponse | undefined): string {
  const { signedIn } = useSession();
  return [signedIn, health?.auth_configured, health?.loopback_role].join(":");
}
