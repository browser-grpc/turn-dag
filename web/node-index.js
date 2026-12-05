// Node-index selection: pick where a browser wallet should mint,
// bond, burn, and dial. The index (deploy/control.sh index) lists
// each fleet node with its descriptor (carrying checkpointSigner
// and beaconSigner) and its signed load beacon. Beacons are
// *hints*: selection only ranks nodes here; the caller still
// probes the chosen node (STUN binding / descriptor fetch) before
// committing a burn, and a node whose beacon is missing,
// unverified, stale, full, or quarantined is skipped.

export function loadRatio(node) {
  const b = node?.beacon;
  if (!b || !(b.totalQuota > 0)) return 1;
  return b.activeAllocations / b.totalQuota;
}

/// Expected beacon signer for a node: the dedicated beacon pin
/// when the descriptor carries one, else the checkpoint pin.
export function beaconPin(node) {
  return node?.descriptor?.beaconSigner || node?.descriptor?.checkpointSigner || null;
}

/// A node's beacon is usable only when it is verified, signed by
/// the key its descriptor pins, fresh, and not at quota.
export function beaconUsable(node, now, maxBeaconAgeSecs = 60) {
  const b = node?.beacon;
  const pin = beaconPin(node);
  return (
    !node?.quarantined &&
    b?.verified === true &&
    typeof b.ts === 'number' &&
    now - b.ts <= maxBeaconAgeSecs &&
    b.ts <= now + 300 &&
    b.activeAllocations < b.totalQuota &&
    !!pin &&
    b.signer === pin
  );
}

/// Ordered candidates, best first: load ratio, then measured
/// RTT (`opts.rttByName`, ms; unknown = Infinity), then name.
export function rankNodes(index, now, opts = {}) {
  const maxAge = opts.maxBeaconAgeSecs ?? 60;
  const rtt = opts.rttByName || {};
  const nodes = (index?.nodes || []).filter((n) => beaconUsable(n, now, maxAge));
  nodes.sort(
    (a, b) =>
      loadRatio(a) - loadRatio(b) ||
      (rtt[a.name] ?? Infinity) - (rtt[b.name] ?? Infinity) ||
      String(a.name).localeCompare(String(b.name)),
  );
  return nodes;
}

export function selectNode(index, now, opts = {}) {
  return rankNodes(index, now, opts)[0] || null;
}
