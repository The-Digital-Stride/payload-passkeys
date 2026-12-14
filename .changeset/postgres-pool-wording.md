---
'@the-digital-stride/payload-passkeys': patch
---

README and `refuseSignInUnless` docs: say that Payload's Postgres adapter only keeps a connection for itself before Payload 3.94.1. A pool of at least 3 is still the advice for every supported version.
