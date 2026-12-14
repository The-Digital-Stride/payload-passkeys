# @the-digital-stride/payload-passkeys

## 1.2.1

### Patch Changes

- [#32](https://github.com/The-Digital-Stride/payload-passkeys/pull/32) [`0a97816`](https://github.com/The-Digital-Stride/payload-passkeys/commit/0a97816bf5917cd015fefc558735e6e0619a0e93) Thanks [@thedigitalstride](https://github.com/thedigitalstride)! - README and `refuseSignInUnless` docs: say that Payload's Postgres adapter only keeps a connection for itself before Payload 3.94.1. A pool of at least 3 is still the advice for every supported version.

- [#35](https://github.com/The-Digital-Stride/payload-passkeys/pull/35) [`0743c59`](https://github.com/The-Digital-Stride/payload-passkeys/commit/0743c593d9b3184603e897b356be2a6b6b5fb2c8) Thanks [@thedigitalstride](https://github.com/thedigitalstride)! - README: the compatibility table adds Payload 3.94.2, which every pull request now tests on all three databases, and says not to use this version on a Payload 4 beta yet.

- [#33](https://github.com/The-Digital-Stride/payload-passkeys/pull/33) [`4b3ad2b`](https://github.com/The-Digital-Stride/payload-passkeys/commit/4b3ad2b26f7d900e7719755ddfc1f779ac38ba6d) Thanks [@thedigitalstride](https://github.com/thedigitalstride)! - Update `@simplewebauthn/server` from 14.0.3 to 14.1.0. Android Key attestation now checks the root certificate before the chain and knows Google's new CA1 trust anchor, and TPM attestation parses more key schemes. In the plugin's logs, a refused origin now reads `verification_failed: Unexpected response origin …` (it used to say "authentication response origin" or "registration response origin").

## 1.2.0

### Minor Changes

- [#23](https://github.com/The-Digital-Stride/payload-passkeys/pull/23) [`4a228a4`](https://github.com/The-Digital-Stride/payload-passkeys/commit/4a228a40f553d21996999b94cf1470f9982432cf) Thanks [@thedigitalstride](https://github.com/thedigitalstride)! - Helpers for SSO hosts, from the first site to run 1.1.0 with Google sign-in:

  - `refuseSignInUnless(isAllowed)` is a ready-made `beforeLogin` hook. It refuses disabled users on every sign-in (Payload's own login, passkeys, `signInVerifiedUser` and reset password). It also re-checks the saved record, so with database transactions on, a user disabled at the moment they sign in is refused and stays disabled. The check never receives the password hash, salt or sessions.
  - `safeAdminRedirect` is exported from the main entry and from `/client`. It now refuses encoded slashes, backslashes and dots in the path, and takes an optional `maxLength` for hosts that carry the return path in a cookie.
  - README fixes:
    - The offboarding sample cleans up on every save that disables a user, and says which databases run transactions.
    - The Vercel rate-limit sample sets a timeout and skips the `status` check.
    - The SSO callback sample deletes the state cookie on its own path and checks Google's `hd` and `email_verified`.
    - New testing and styling notes.

## 1.1.0

### Minor Changes

- [#20](https://github.com/The-Digital-Stride/payload-passkeys/pull/20) [`25a3517`](https://github.com/The-Digital-Stride/payload-passkeys/commit/25a351762f07962b6e68e53e6670dac7ca889367) Thanks [@thedigitalstride](https://github.com/thedigitalstride)! - SSO sites: `reauthentication: 'sign-in-again'` replaces the password prompt with a "Sign in again" dialog for admins who sign in with SSO, `signInVerifiedUser` starts a Payload session from a host's own SSO callback, `resetPasskeys` is exported for offboarding hooks, `SignInRefused` is exported so hosts can check `error.reason`, and `onSignIn` receives `method` (`'passkey'` or `'sso'`). The reset command's message now names the collection.

## 1.0.0

### Major Changes

- [#13](https://github.com/The-Digital-Stride/payload-passkeys/pull/13) [`415f2a5`](https://github.com/The-Digital-Stride/payload-passkeys/commit/415f2a5ab172f61439581cc6366de8ce365bfcb5) Thanks [@thedigitalstride](https://github.com/thedigitalstride)! - First stable release. Admins of a Payload `>=3.90 <4` site, on MongoDB, Postgres or SQLite, can sign in to the admin with a passkey (Touch ID, Face ID, Windows Hello, an Android fingerprint, or the device's own PIN or password) alongside their email and password. They add, rename and remove passkeys from the Passkeys section on their account page, and are offered one after a password sign-in. See the README for requirements and setup.

### Patch Changes

- [#9](https://github.com/The-Digital-Stride/payload-passkeys/pull/9) [`04f262f`](https://github.com/The-Digital-Stride/payload-passkeys/commit/04f262fee57a9471746222321915eeb260681b87) Thanks [@thedigitalstride](https://github.com/thedigitalstride)! - When passkey sign-in ends without a passkey, the login page now says how to add one ("No passkey was used. If you haven’t added one yet, sign in with your password, then add one from your account.") instead of "Passkey sign-in was cancelled." The browser reports a dismissed prompt and a device with no passkey for the site the same way, so the message covers both. Sites that override `signInCancelled` keep their own text.

- [#8](https://github.com/The-Digital-Stride/payload-passkeys/pull/8) [`a257d3e`](https://github.com/The-Digital-Stride/payload-passkeys/commit/a257d3efec969062c8f632dada3160ef25530059) Thanks [@thedigitalstride](https://github.com/thedigitalstride)! - Passkeys no longer stay off until a restart when the MongoDB index check fails at boot for a passing reason, such as a dropped database connection while a deploy's servers start. A passkey request checks again, at most every 30 seconds per server, and passkey sign-in comes back once the indexes exist. Password sign-in was never affected.
