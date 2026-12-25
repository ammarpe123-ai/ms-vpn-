# Third-Party Notices

## libbox / sing-box VPN engine

- Android binding: `com.github.singbox-android:libbox:1.14.4`
- Binding source: https://github.com/singbox-android/libbox/tree/1.14.4
- Binding license: GNU General Public License, version 3 (GPL-3.0).
- Embedded engine source: https://github.com/SagerNet/sing-box/tree/v1.14.4
- The Android binding packages the sing-box engine. The app must be distributed in a way that satisfies the applicable GPL-3.0 obligations for the combined work. This project therefore treats the distributed Android application as GPL-3.0-covered unless a qualified legal review or separate commercial permission establishes another valid basis.
- The GPL permits commercial distribution and charging a price. Recipients must receive the rights required by the GPL, including access to the corresponding source and permission to modify and redistribute covered code.
- The full GPL-3.0 text is included at `LICENSES/GPL-3.0.txt`.
- Source corresponding to each release must be pinned to the exact dependency versions and made available to recipients as required by GPL-3.0. Do not publish a release until the complete source bundle, dependency notices, and build instructions have been checked.

The upstream sing-box license at v1.14.4 also carries this additional term, which must be preserved where applicable: “no derivative work may use the name or imply association with this application without prior consent.”

## Important release controls

1. Keep this notice and the complete license text in every distributed release.
2. Add an in-app **Open Source Licenses** screen or an equally clear, easily accessible legal-notices section.
3. Preserve all upstream copyright, license, and applicable additional-term notices.
4. Inventory the exact transitive dependencies embedded in the libbox artifact before release; this file is an initial notice, not yet a complete software bill of materials.
5. Do not place customer credentials, VPN server secrets, private keys, or user records in the public source bundle.

## Scope note

This notice records the currently pinned Android binding version in the inspected development branch. Re-check the exact artifact, upstream license files, and transitive dependency licenses whenever libbox or sing-box is upgraded.
