import {cryptosuite} from '../lib/index.js';
import {curveFixtures} from './test-vectors.js';
import {expect} from 'chai';

describe('verification data', () => {
  for(const curve of ['P-256', 'P-384']) {
    it(`uses the shared verifier for ${curve} when available`, async () => {
      const {keyMaterial} = curveFixtures.find(f => f.curve === curve);
      const verificationMethod = {
        type: 'Multikey', publicKeyMultibase: keyMaterial.publicKeyMultibase
      };
      const digests = [];
      const options = {
        cryptosuite: {
          ...cryptosuite,
          async canonize(input, {messageDigestAlgorithm}) {
            digests.push(messageDigestAlgorithm);
            return input.type;
          }
        },
        verificationMethod,
        document: {type: 'credential'},
        proof: {type: 'proof'},
        dataIntegrityProof: {ensureSuiteContext() {}}
      };
      const fallback = await cryptosuite.createVerifyData(options);
      const verifier = await cryptosuite.createVerifier({verificationMethod});
      let calls = 0;
      const shared = await cryptosuite.createVerifyData({
        ...options,
        async getVerifier() {
          ++calls;
          return verifier;
        }
      });
      expect(calls).to.equal(1);
      expect(shared).to.deep.equal(fallback);
      expect(shared.length).to.equal(curve === 'P-256' ? 64 : 96);
      expect(digests).to.deep.equal(
        Array(4).fill(curve === 'P-256' ? 'SHA-256' : 'SHA-384'));
    });
  }
});
