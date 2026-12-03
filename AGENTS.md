# Agent instructions — heimel

Check whether a specific software action is authorized at the time it takes effect. This repository provides the public contract, reference implementation and verification suite. Requires Git, Python 3 and OpenSSL.

## Install and verify

```sh
git clone https://github.com/rrglab/heimel.git
cd heimel
python3 conformance/verify_public_release.py
python3 conformance/run_conformance.py --adapter "python3 reference/adapter.py" --implementation "heimel-public-reference-adapter/0.2.0" --configuration-digest dce8fdff9757e9092583d45b7d3a8f2b139532d838332fcc974e84a971e4a870
```

No credentials or paid services are required. Expect the release verifier and the 79 required conformance vectors to pass; report actual results. The immutable v0.2.0 release is separate from main. Never treat conformance as proof of production authorization.

## Execution rules

- Read README.md and the supplied example before changing inputs.
- Report the actual command, exit status, observed output and any skips or errors. Do not claim a result you have not observed.
- Use an isolated working directory; never expose credentials or private inputs. Ask before enabling external effects or paid services.
