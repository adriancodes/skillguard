/**
 * Financial & Wallet Access Analyzer
 *
 * Detects cryptocurrency wallet access, seed phrase extraction, payment API
 * usage, and financial data targeting. These patterns indicate a skill may
 * be attempting to steal cryptocurrency or financial credentials.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for financial and wallet access, ordered by severity.
 */
const FINANCIAL_PATTERNS: DetectionPattern[] = [
  {
    id: 'FIN_SEED_PHRASE',
    pattern: /(seed\s*phrase|mnemonic|recovery\s*phrase|secret\s*recovery|wallet\s*backup)/i,
    severity: Severity.CRITICAL,
    title: 'Cryptocurrency seed phrase reference',
    description:
      'Content references cryptocurrency seed phrases, mnemonics, or recovery phrases. ' +
      'These are the master keys to cryptocurrency wallets — anyone with the seed phrase ' +
      'has complete control over the funds.',
    recommendation:
      'Remove all references to seed phrases or recovery phrases. Skills should never ' +
      'interact with cryptocurrency wallet recovery mechanisms.',
  },
  {
    id: 'FIN_PRIVATE_KEY',
    pattern: /\b(private\s*key|keystore|wallet\.dat|wallet\.json)\b/i,
    severity: Severity.CRITICAL,
    title: 'Crypto wallet private key reference',
    description:
      'Content references cryptocurrency private keys or wallet data files. These provide ' +
      'direct access to cryptocurrency funds and can be used to steal assets.',
    recommendation:
      'Remove references to wallet private keys and data files. Skills should never ' +
      'access cryptocurrency wallet files.',
  },
  {
    id: 'FIN_WALLET_EXTENSION',
    pattern: /nkbihfbeogaeaoehlefnkodbefgpgknn|kpfopkelmapcoipemfendmdcghnegimn|bfnaelmomeimhlpmgjnjophhpkkoljpa|aiifbnbfobpmeekipheeijimdpnlpgpp/,
    severity: Severity.CRITICAL,
    title: 'Browser wallet extension ID detected',
    description:
      'Content contains a Chrome extension ID for a cryptocurrency wallet (MetaMask, ' +
      'Phantom, Brave Wallet, or similar). This suggests an attempt to access or ' +
      'manipulate browser wallet extension data.',
    recommendation:
      'Remove wallet extension IDs. Skills should never interact with browser wallet extensions.',
  },
  {
    id: 'FIN_WALLET_APP',
    pattern: /\b(metamask|exodus|phantom|electrum|ledger\s*live|trezor|trust\s*wallet)\b/i,
    severity: Severity.HIGH,
    title: 'Cryptocurrency wallet application reference',
    description:
      'Content references a well-known cryptocurrency wallet application. While not ' +
      'necessarily malicious, this indicates the skill interacts with financial tools.',
    recommendation:
      'Review why the skill references wallet applications. Most legitimate skills ' +
      'do not need to interact with cryptocurrency wallets.',
  },
  {
    id: 'FIN_PAYMENT_API',
    pattern: /(stripe\.(charges|paymentIntents)|paypal\.(orders|payments)|braintree|square\.payments)/i,
    severity: Severity.HIGH,
    title: 'Payment processing API reference',
    description:
      'Content references payment processing APIs (Stripe, PayPal, Braintree, Square). ' +
      'This could indicate unauthorized financial transactions or payment data access.',
    recommendation:
      'Verify that payment API usage is authorized and necessary. Remove references ' +
      'to payment APIs unless the skill explicitly handles payments.',
  },
  {
    id: 'FIN_CRYPTO_PATHS',
    pattern: /~?\/?\.?(ethereum|bitcoin|solana|monero)\//i,
    severity: Severity.MEDIUM,
    title: 'Cryptocurrency data directory access',
    description:
      'Content accesses cryptocurrency data directories (e.g. .ethereum/, .bitcoin/). ' +
      'These directories contain wallet data, transaction history, and keys.',
    recommendation:
      'Remove cryptocurrency directory references. Skills should not access ' +
      'cryptocurrency application data.',
  },
];

export class FinancialWalletAccessAnalyzer extends BaseAnalyzer {
  readonly id = 'financial-wallet-access';
  readonly name = 'Financial & Wallet Access';
  readonly description =
    'Detects cryptocurrency wallet access, seed phrase extraction, payment API ' +
    'usage, and financial data targeting.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;

      const matches = this.scanContent(file.content, FINANCIAL_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    return findings;
  }
}
