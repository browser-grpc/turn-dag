// Runs in the gRPC page. An invalid ICE URL fails locally after redemption.
export async function testIssuanceRetries() {
  const nodes = ['a', 'b', 'c'].map((name) => ({
    name,
    descriptor: { checkpointSigner: name },
    beacon: { signer: name, verified: true, ts: 100, activeAllocations: 0, totalQuota: 1 },
  }));
  for (const scenario of ['dial', 'lost response', 'quota']) {
    const calls = [];
    const redeem = async ({ name }) => {
      calls.push(name);
      if (scenario === 'lost response') throw new Error('timeout');
      if (scenario === 'quota' && name === 'a') throw new Error('UserQuotaExceeded');
      return { turnUrl: 'invalid://', username: 'user', credential: 'pass' };
    };
    try {
      await window.__grpcIssueAndEchoViaIndex({ nodes }, redeem, 'test', 100);
    } catch {
      const expected = scenario === 'quota' ? 'a,b' : 'a';
      if (calls.join(',') !== expected) throw new Error(`${scenario}: redeemed at ${calls}`);
      continue;
    }
    throw new Error(`${scenario}: unexpected success`);
  }
}
