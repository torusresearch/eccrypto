---
"@toruslabs/eccrypto": patch
---

Accept valid signatures with a high S value in `verify` again, as in 6.x. `sign` still produces low-S signatures.
