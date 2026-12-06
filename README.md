# Security Contact Check

Check vulnerability disclosure contact details before deploying a security.txt file. The sample passes on the chosen date.

## Use in CI or automation

From the repository root, run the bundled example:

```sh
python3 check_contact.py example.security.txt --as-of 2026-01-01 --json
```

Expected result:

```text
{"valid": true, "findings": []}
```

## Usage details

Check a local `security.txt` before publishing it. An expired file or missing contact can leave someone who discovers a vulnerability without clear reporting instructions. This command lets maintainers catch those problems during review or in a scheduled CI job.

The checker runs offline with Python 3.9 or newer and its standard library.

## Try it

From the repository root, check the sample against a fixed date:

```sh
python3 check_contact.py example.security.txt --as-of 2026-01-01
```

This example should exit with status 0. To see an expired-file finding, change the date to `2027-01-02`. The example address is a placeholder. Replace it with a monitored reporting channel and set an appropriate expiry before publishing your own file.

## Check your file

```sh
python3 check_contact.py public/.well-known/security.txt
python3 check_contact.py public/.well-known/security.txt --json
```

Substitute the path your site deploys. By default the checker uses the current time. Use `--as-of YYYY-MM-DD` for a reproducible check at midnight UTC on that date.

| Exit status | Meaning |
| --- | --- |
| 0 | The file passed the implemented checks. |
| 1 | The checker found a problem in the file. |
| 2 | The command could not process the input or arguments. |

## CI use

Keep the checker alongside your site and run it after checkout, using the same command you would run locally. For a GitHub Actions job with Python 3 available:

```yaml
- name: Check vulnerability reporting contact
  run: python3 check_contact.py public/.well-known/security.txt
```

Run this step on pull requests and on a daily schedule. A scheduled run can catch an expiry even when nobody has changed the file. Use the current clock for this job.

## Coverage

The checker reads plaintext fields, allows comments and extension fields, and checks for a contact URI and a single future expiry timestamp. A passing result covers a subset of the security.txt specification. Separately verify that your server delivers the intended file over HTTPS at `/.well-known/security.txt`, and that your team receives reports sent through the published contact. OpenPGP signature verification and network checks are outside its scope. [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116.html)

## Development

Run the CLI regression suite with `python3 -m unittest discover -v`. The project uses the [MIT License](LICENSE).
