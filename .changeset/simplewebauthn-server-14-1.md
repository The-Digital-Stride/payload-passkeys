---
'@the-digital-stride/payload-passkeys': patch
---

Update `@simplewebauthn/server` from 14.0.3 to 14.1.0. Android Key attestation now checks the root certificate before the chain and knows Google's new CA1 trust anchor, and TPM attestation parses more key schemes. In the plugin's logs, a refused origin now reads `verification_failed: Unexpected response origin …` (it used to say "authentication response origin" or "registration response origin").
