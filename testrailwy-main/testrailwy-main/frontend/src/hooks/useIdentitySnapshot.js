import { useEffect, useState } from "react";
import { getIdentitySnapshot, subscribe } from "../lib/crypto/vault";

/**
 * Live E2EE identity state. Pages gate their chat bootstrapping on
 * `unlocked` so REST history is only decoded after the vault is open.
 */
const useIdentitySnapshot = () => {
  const [snapshot, setSnapshot] = useState(getIdentitySnapshot);

  useEffect(() => {
    // subscribe() delivers vault events, not snapshots — always re-read state.
    const unsubscribe = subscribe(() => setSnapshot(getIdentitySnapshot()));
    setSnapshot(getIdentitySnapshot());
    return () => unsubscribe();
  }, []);

  return snapshot;
};

export default useIdentitySnapshot;
