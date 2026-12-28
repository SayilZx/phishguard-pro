# Where this list comes from

`passwords.txt` holds common passwords that Tabbas refuses at sign-up. The app only reads it.

- Source: SecLists, `Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt`
- Repository: https://github.com/danielmiessler/SecLists, commit `c205c36a445bff37f8e58a9ec829105cd4975c58`
- SHA-256 of the original file: `424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51`
- Kept: entries of 12 or more characters, in lower case, sorted, without repeats (46,146 entries). Shorter ones are refused for their length.
- SHA-256 of `passwords.txt`: `e1e5d002f1b7144d4826ff33ac03fa25ce5e1bb214ffde9c82da2245190716fb`
- Licence: MIT, see `LICENSE-SecLists.txt`
