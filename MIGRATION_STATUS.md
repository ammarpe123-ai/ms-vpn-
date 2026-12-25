# MS VPN public repository migration

The public repository contains a source snapshot synchronized from the private development repository.

- Source repository: https://github.com/ammarpe123-ai/customer-vpn-android
- Source branch: `feature/ms-vpn-complete-20261214`
- Source commit: `0e7e609d424da1ea459b806daf9ffbe1e962ac80`
- Source snapshot: 63 tracked files
- Target repository: https://github.com/ammarpe123-ai/ms-vpn-
- Target branch: `main`
- Import type: complete working-tree snapshot; original source commit history and other branches are not mirrored.

## Public-release hygiene

- No real `.env` file, signing keystore, private key, or production token is included in this snapshot.
- `backend/.env.example` contains placeholders only.
- `.gitignore` excludes `.env`, `.env.*`, keystores, local properties, and secret directories.
- Keep production credentials, customer subscription URLs, raw VPN configurations, and signing material out of this public repository.

## Verification boundary

The snapshot records source code and tests. It does not claim that a real VPN tunnel, proxy egress, DNS leak behavior, or production backend has been verified on a physical device. See `README.md` for current implementation status and limitations.
