import { useEffect, useState } from "react";
import type { VulnerabilityInventory } from "@appsec/shared";
import { vulnerabilityApi } from "../../lib/audit";

export function useInventory(revision: number) {
  const [inventory, setInventory] = useState<VulnerabilityInventory>();
  const [error, setError] = useState("");
  useEffect(() => {
    let disposed = false;
    setError("");
    void vulnerabilityApi
      .inventory()
      .then((value) => {
        if (!disposed) setInventory(value);
      })
      .catch((reason) => {
        if (!disposed)
          setError(
            reason instanceof Error ? reason.message : "Inventory unavailable",
          );
      });
    return () => {
      disposed = true;
    };
  }, [revision]);
  return { inventory, setInventory, error };
}
