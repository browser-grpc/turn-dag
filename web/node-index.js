// Node-index selection: pick where a browser wallet should mint,
// bond, burn, and dial. The index (deploy/control.sh index) lists
// each fleet node with its descriptor (carrying checkpointSigner)
// and its signed load beacon. Beacons are *hints*: selection only
// ranks nodes here; the caller still probes the chosen node (STUN
// binding / descriptor fetch) before committing a burn, and a node
// whose beacon is missing, unverified, stale, or full is skipped.

export function loadRatio(node) {
  const b = node?.beacon;
  if (!b || !(b.totalQuota > 0)) return 1;
  return b.activeAllocations / b.totalQuota;
}

export function selectNode(index, now, maxBeaconAgeSecs = 60) {
  const nodes = (index?.nodes || []).filter((n) => {
    const b = n?.beacon;
    return (
      b?.verified === true &&
      typeof b.ts === 'number' &&
      now - b.ts <= maxBeaconAgeSecs &&
      b.ts <= now + 300 &&
      b.activeAllocations < b.totalQuota &&
      n.descriptor?.checkpointSigner
    );
  });
  nodes.sort((a, b) => loadRatio(a) - loadRatio(b) || String(a.name).localeCompare(String(b.name)));
  return nodes[0] || null;
}
