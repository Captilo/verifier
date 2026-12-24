# Captilo verifier

Check a Captilo proof yourself: no account, no Captilo server, no need to trust us.

[Captilo](https://captilo.app) is an evidence camera for phones. Each photo is hashed on the
phone and the hashes are recorded on the Sonic blockchain. A Captilo certificate is a PDF that
carries the photo and its signed record. This script reads such a PDF, recomputes both hashes
from the bytes in the file and compares them with the public record on Sonic.

It is one file of Python, written to be read. It uses only the Python standard library, and it
talks to a public Sonic node, never to a Captilo server.

## What it checks

It reads three kinds of file:

- a **proof certificate** (one photo),
- a **multi-proof certificate** (up to 20 photos, one page each),
- a **report** made from a template in the app (job completion, installation report, rental
  handover, boundary walk, field check, open walk): signed report pages in front of the proof
  pages.

For each file:

1. **The file itself.** One revision only, every object where the cross-reference table says it
   is, and each page draws only what the Captilo app draws. A file with comments or other
   changes added after it was issued, or a page with something laid over the photo, does not
   pass. A file that Apple's PDF software (Preview, iOS) only saved again passes when nothing
   it shows has changed, and the script says so.
2. **The picture hash.** SHA-256 of the JPEG that the page draws.
3. **The record hash.** SHA-256 of the embedded record (time, place, device, capture details),
   byte for byte.
4. **The chain.** Both hashes must equal the entry in the Captilo registry on Sonic under the
   proof's Event ID.
5. **For a report:** the report pages must be the ones that were signed, and signed by the same
   device as the photos.
6. **The eIDAS timestamp,** when the certificate carries one and the chain verified the proof.
   The script reads the RFC 3161 token from the file and checks its signature against the
   timestamp services listed in the script (today APED, Greece), using the service's CA
   certificate from that list and never one taken from the token. The token must cover the
   hashes checked above. The result is printed beside the verdict and never changes it.

Nothing that the file merely claims about itself counts. Only values recomputed from the bytes
in the file are compared with the chain.

## Run it

You need Python 3.8 or newer and Poppler's `pdftotext` (used only to read the text printed on
the page).

- Linux: `sudo apt install poppler-utils`
- macOS: `brew install poppler`
- Windows: install a Poppler build and pass its `bin` folder with `--poppler`

```
python3 verify_captilo_certificate.py certificate.pdf
python3 verify_captilo_certificate.py certificate.pdf --poppler "C:\poppler\bin"
python3 verify_captilo_certificate.py certificate.pdf --rpc https://rpc.soniclabs.com --json
```

| Option | Meaning |
|---|---|
| `--rpc` | any Sonic mainnet RPC endpoint (default `https://rpc.soniclabs.com`) |
| `--poppler` | folder that holds `pdftotext`, if it is not on your PATH |
| `--registry` | another registry contract address |
| `--json` | print the result as JSON |
| `--tsa-list` | a JSON file of further timestamp services to accept in addition to the built-in list; results from it are marked as such |
| `--save-timestamp DIR` | write each verified proof's timestamp token to `DIR` as `<eventId>.tst`, with the service's CA certificate and a text file holding the OpenSSL command to check it yourself |

The only network request the script makes is to the Sonic node you name. The registry is
`0x3A6873D7A36E3FcD89AF557a24de2DaAFf09cB9b` on Sonic mainnet (chain ID 146); every
certificate's transaction shows this address as its recipient, so you can confirm it on any
Sonic block explorer.

## Reading the result

| Result | Meaning |
|---|---|
| `VERIFIED` | the photo and the record in the file are the ones recorded on Sonic |
| `MULTI_VERIFIED` | the same, for every proof in the file |
| `MULTI_PARTIAL`, `MULTI_NOT_VERIFIED` | some, or none, of the proofs verified; each page has its own line |
| `TAMPERED_PHOTO` | the photo differs from the recorded one |
| `TAMPERED_DETAILS` | the record (time, place, device) differs from the recorded one |
| `TAMPERED_BOTH` | both differ |
| `TAMPERED_CERTIFICATE` | the file or a page is not as the app wrote it |
| `UNCHECKED` | there was nothing the script could recompute, for example an older certificate format or a file edited after issue. This is not a finding of tampering |
| `NOT_FOUND` | no entry on Sonic under this Event ID |
| `LOOKUP_FAILED` | the Sonic node could not be read. Try again; this is not a verdict |

Exit codes: `0` every proof verified, `1` not verified, `2` not a current Captilo certificate,
`3` the blockchain could not be read.

For a verified proof the script also prints when it was anchored on Sonic and whether the
capture was online or offline. An offline capture carries the phone's own clock time, and the
script says so.

The timestamp line reads one of:

| Line | Meaning |
|---|---|
| `eIDAS timestamp checked: <time>, <service>, qualified` | the token is signed by a listed service and covers this proof. "Qualified" appears only inside the service's qualified period and when the token carries the service's own qualified statement. It then says whether the token covers the photo and its record, or the photo only |
| `No eIDAS timestamp in this certificate` | the file carries no token (certificates made before the app wrote it into the file, or the service did not answer at capture). Not a fault |
| `The eIDAS timestamp in this certificate does not check out` | a token is there but fails, with the reason. The Sonic verdict above it still stands |
| `Timestamp from a service not on Captilo's list; not checked` | the token is signed by a service the script does not list |
| `Timestamp not checked: the proof is not verified` | the script looks at a token only after the chain verified the proof |

The script opens no address named in a token, so it does not check whether a timestamp
certificate was revoked. The EU's validator (DSS) does that, online; `--save-timestamp` gives
you the token to hand to it.

## What a result does not show

- **Not that the scene is real.** A proof shows that this file came from a capture on a phone
  at the recorded time and has not changed since. A photo of a screen or of a print still gets
  a valid proof.
- **Not who took the photo.** A capture is authorised on the device; the record holds no name
  and no identity.
- **Not that a report's text is true.** The check shows that the report pages have not changed
  since they were signed, and that the same device signed them and the photos.
- **Not the device check.** The result of the phone's hardware attestation is inside the signed
  record, but only Captilo's server and the platform vendor could check it at capture.
- **Not revocation of the timestamp service's certificate** (see above).
- **Not older formats.** Certificates from before the public release read `UNCHECKED`.

## Try it

Any certificate you hold will do. To make one yourself, install the Captilo app (free plan, on
[Google Play](https://play.google.com/store/apps/details?id=com.validag.captilo) and the
[App Store](https://apps.apple.com/app/captilo/id6833060801)), take a photo, wait until it shows as verified and create its certificate.

`sample/` holds a real certificate you can run the script on straight away:

```
python verify_captilo_certificate.py sample/captilo-sample-certificate.pdf
```

It should end with `VERIFIED: 1 of 1 proof(s) verified.` Change a single byte of the photo inside it and
the result becomes `TAMPERED_PHOTO`.

## The same rules, three times

The Captilo app, [captilo.app/verify](https://captilo.app/verify) and this script each apply
the same rules in separate code. They are kept in agreement by a shared set of test files, not
by a shared library, so a bug in one is not a bug in all three. A step-by-step description of
the check is at
[captilo.app/independent-verification](https://captilo.app/independent-verification).

## Reporting a problem

If the script accepts a file it should not, or rejects a genuine one, please write to
contact@captilo.app before opening a public issue.

## Licence

Apache License 2.0, see [LICENSE](LICENSE). Copyright 2026 Validag Solutions Ltd.
