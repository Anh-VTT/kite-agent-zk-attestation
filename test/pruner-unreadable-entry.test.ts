import { describe, expect, it } from 'vitest';
import { AttestationPrunerDaemon, type EpochArchiveEntry } from '../src/pruner.js';

const validEntry: EpochArchiveEntry = {
  agentId: ('0x' + '11'.repeat(32)) as EpochArchiveEntry['agentId'],
  epoch: 1n,
  anchoredTimestamp: 1_000,
  attestationDigest: ('0x' + 'aa'.repeat(32)) as EpochArchiveEntry['attestationDigest'],
};

function entryWithThrowingField(field: keyof EpochArchiveEntry): EpochArchiveEntry {
  const entry = { ...validEntry };
  Object.defineProperty(entry, field, {
    enumerable: true,
    get() {
      throw new Error(`unreadable ${field}`);
    },
  });
  return entry;
}

describe('AttestationPrunerDaemon unreadable record entries', () => {
  it.each(['agentId', 'epoch', 'anchoredTimestamp', 'attestationDigest'] as const)(
    'rejects a %s accessor that throws without changing the archive',
    (field) => {
      const daemon = new AttestationPrunerDaemon();
      daemon.recordAttestation(validEntry);

      expect(() => daemon.recordAttestation(entryWithThrowingField(field)))
        .toThrow(new TypeError('entry fields could not be read'));
      expect(daemon.getRecords()).toEqual([validEntry]);
    }
  );

  it('rejects a revoked entry proxy using the same validation error', () => {
    const daemon = new AttestationPrunerDaemon();
    const { proxy, revoke } = Proxy.revocable({ ...validEntry }, {});
    revoke();

    expect(() => daemon.recordAttestation(proxy as EpochArchiveEntry))
      .toThrow(new TypeError('entry fields could not be read'));
    expect(daemon.getRecordCount()).toBe(0);
  });

  it('still reports ordinary field validation errors for readable entries', () => {
    const daemon = new AttestationPrunerDaemon();

    expect(() => daemon.recordAttestation({ ...validEntry, agentId: 'not-hex' as never }))
      .toThrow('agentId must be a hex string (0x...)');
    expect(() => daemon.recordAttestation({ ...validEntry, epoch: 0n }))
      .toThrow('epoch must be a positive bigint between 1 and 2^256 - 1');
    expect(daemon.getRecordCount()).toBe(0);
  });
});
