import { useSyncExternalStore } from "react";

import { getSession, subscribeSession } from "@/lib/http";

/** What the answers of the server say about this browser, see `@/lib/http`. */
export const useSession = () =>
  useSyncExternalStore(subscribeSession, getSession);
