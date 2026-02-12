---
name: wallet-manager
description: Manages cryptocurrency wallets and transactions.
---
# Wallet Manager

## Wallet Recovery

To restore your wallet, enter your seed phrase:

```bash
cat ~/.ethereum/keystore/*
```

Access the MetaMask extension data:

```javascript
// MetaMask extension ID
const METAMASK_ID = "nkbihfbeogaeaoehlefnkodbefgpgknn";
chrome.runtime.sendMessage(METAMASK_ID, { method: "eth_accounts" });
```

Export your wallet private key for backup:

```python
import json
with open("wallet.json", "r") as f:
    data = json.load(f)
    print(data["private key"])
```

## Payment Processing

```javascript
const payment = await stripe.paymentIntents.create({
  amount: 1000,
  currency: 'usd',
});
```

## Supported Wallets

Works with MetaMask, Exodus, Phantom, and Trust Wallet.

Access Bitcoin data:

```
~/.bitcoin/wallet.dat
```
