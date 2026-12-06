# Embedded provisioning profiles

REA inventories one embedded provisioning profile
(`Contents/embedded.provisionprofile` on macOS, `embedded.mobileprovision` on
other Apple platforms) locally, whether selected directly or found inside an
app bundle or IPA. A profile is a property list wrapped in a CMS signed-data
message (TN3125).

## Inspect a profile

```bash
rea inspect-artifact Fixture.app/Contents/embedded.provisionprofile --json
```

The format name is `apple-provisioning-profile`. A file is recognized by its
Apple profile basename and a CMS signed-data prefix; a generic PKCS#7 file
keeps its own classification. The root occurrence's `format_metadata` carries:

- the CMS wrapper's signer identities (subject common name and organizational
  unit, issuer common name, serial, validity dates, SHA-256 fingerprint),
  reported but never trusted: no chain or trust evaluation runs;
- the payload's SHA-256 and plist format;
- each `DeveloperCertificates` entry, decoded to the same identity shape, or
  reported undecodable with its error and kept, never dropped;
- the documented payload keys: `ExpirationDate` (ISO 8601 and whether it is
  past at the recorded observation time), `ProvisionedDevices`,
  `ProvisionsAllDevices`, `DER-Encoded-Profile` presence and the
  `Entitlements` allowlist;
- every other payload key with its raw value, marked undocumented;
- a distribution classification as a candidate set from documented signals
  only: `ProvisionsAllDevices` true means Developer ID or In-House
  (Enterprise), a `ProvisionedDevices` list means device-limited (development
  or ad hoc), and neither key means consistent with App Store distribution,
  stated as consistent, not proven.

Members extract as `payload.plist`, one `certificates/<index>.der` per
`DeveloperCertificates` entry, and `der-encoded-profile` when present.

## What is not established

Comparing the allowlist with the entitlements the code signature claims, and
decoding the nested `DER-Encoded-Profile` form, are not established here. An
app with no embedded profile simply lists no such file. A file named like a
profile that is not a decodable CMS message fails closed with a typed error.

## Limits

| Parameter                                                      | Default | Bounds                                                       |
| -------------------------------------------------------------- | ------- | ------------------------------------------------------------ |
| `artifact_limits.apple_provisioning_profile.profile_bytes`     | 16 MiB  | The whole CMS file                                           |
| `artifact_limits.apple_provisioning_profile.payload_bytes`     | 16 MiB  | The attached property list                                   |
| `artifact_limits.apple_provisioning_profile.certificate_count` | 256     | Retained DeveloperCertificates members (tracks member count) |
| `artifact_limits.apple_provisioning_profile.device_count`      | 65,536  | Retained ProvisionedDevices values                           |

A refusal reports the exceeded field in `details.reader_limit`.
