# Conformance bench

This folder runs the [OpenID Foundation conformance suite](https://gitlab.com/openid/conformance-suite) against the playground built from this repository.
The CI runs it on pushes and pull requests, in the `conformance` job of `.github/workflows/tests.yaml`.
The job has one run for each plan.
The `check` job needs the job, so a failed plan blocks a merge.

This page is for the maintainers of the playground.
It explains how to run the bench, read its results, and update the suite version and the expected results.
It assumes Docker with Compose, [uv](https://docs.astral.sh/uv/), OpenSSL 1.1.1 or later, jq, and basic knowledge of OpenID Connect.
It does not explain the test modules: see the [suite documentation](https://gitlab.com/openid/conformance-suite/-/wikis/home).

## Run the bench

Run the script from the root of the repository:

```bash
conformance/run.sh
```

Give plan names to run only some plans:

```bash
conformance/run.sh basic dynamic
```

`just conformance` runs the same script, with the same arguments.

The plans are `config`, `basic`, `dynamic`, `dynamic-id_token`, `dynamic-id_token-token`, `dynamic-code-id_token`, `dynamic-code-token`, `dynamic-code-id_token-token`, `implicit`, `hybrid`, `formpost-basic`, `formpost-implicit`, `formpost-hybrid`, `rp-initiated-logout-basic`, `rp-initiated-logout-implicit`, `rp-initiated-logout-hybrid`, `backchannel-logout-basic`, `backchannel-logout-implicit` and `backchannel-logout-hybrid`.
Without a name, the script runs all of them, in this order.
An unknown name prints the usage and exits with 2.

The script does these steps:

1. Download the suite runner, `run-test-plan.py` and its two modules, into `conformance/.cache/`.
2. Make a TLS certificate for the suite nginx, into `conformance/tls/`.
3. Build the playground image from the `Dockerfile`, and start the suite, its database, its nginx proxy, the playground and Caddy.
   The playground also listens on `127.0.0.1:8445`, for its management API.
4. Wait for the suite.
5. Run the plans you chose, or all of them.
   `config` is the Config plan.
   `basic` is the Basic plan with discovery and static clients.
   `dynamic` is the Dynamic plan with the `code` response type.
   The five `dynamic-<response type>` plans are the Dynamic plan with another response type: `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token`.
   A hyphen replaces the space in their short names.
   `implicit` and `hybrid` are the Implicit and Hybrid plans, with discovery and static clients.
   `formpost-basic`, `formpost-implicit` and `formpost-hybrid` are the Form Post plans of the same three flows.
   The `rp-initiated-logout-<flow>` plans are the RP-Initiated Logout plan, with dynamic registration.
   The `backchannel-logout-<flow>` plans are the Back-Channel Logout plan, with the same variants.
   The suite asks for the response type when it creates these plans.
   So each of them runs the suite plan once for each response type of its flow, as the certification needs:
   `code` for `basic`, `id_token` and `id_token token` for `implicit`, and `code id_token`, `code token` and `code id_token token` for `hybrid`.
   The plans with static clients run one module at a time.
   The plans with dynamic registration run three modules at a time, two plans at once, next to the plans with static clients.
6. Compare the results with the expected files of the plans that ran.
7. If the Dynamic plans ran, run `oidcc-server-rotate-keys` again in each of them, after a key rotation.
   This step needs the results of the previous step to match the expected files.
8. Stop and remove the containers.

The script refuses to start when the containers of a previous run still exist, for example after `--keep`.
It prints the command that stops them.

The script exits with 0 only when the results match the expected files.
A failure or a warning that is not in the expected failures of the plan fails the run.
An entry that no longer happens also fails the run.
With the images in the Docker cache, a run of all the plans takes about eight minutes.
The first run also pulls about 1.5 GB of suite images and builds the playground image.

The suite publishes ports 8443 and 8444 on `127.0.0.1`.
The playground port is not published: only the suite reaches it, at `https://playground`.

## TLS in front of the playground

The suite requires HTTPS URLs from the server under test.
Caddy serves the playground over HTTPS, as `Caddyfile` sets:

- The `caddy` service has the network name `playground`, and forwards the requests to the `app` service, the playground.
- The certificate comes from the internal CA of Caddy.
  The CA stays in the `caddy` container, and nothing installs it in a trust store.
- The suite accepts any certificate, so no trust setup is needed, on the host or in the suite.
- The playground runs with `PROXY_FIX=true`, so its issuer and endpoint URLs start with `https://playground`.

The playground also fetches URLs of the suite, for example the `jwks_uri`, the `sector_identifier_uri` and the `request_uri` of a client.
The certificate of the suite nginx has no subject alternative name, so the playground would refuse it.
`run.sh` makes a new certificate at each run, with the name `localhost.emobix.co.uk` as SAN, in `conformance/tls/`.
Compose mounts it in the suite nginx, and in the playground container, which trusts it through `SSL_CERT_FILE`.
No private key is committed: `conformance/tls/` is ignored by git.

## Read the results

The script prints one line for each test module, then the unexpected results.
For each unexpected result, it prints a template entry for the expected failures of the plan.

The script also exports the result of each plan to a zip file in `conformance/results/`.
Each run removes the previous files.
When the run fails, the script also saves the logs of the playground, Caddy and the suite to `conformance/results/compose.log`.
In the CI, each plan runs in its own job.
When a job fails, it keeps this folder as the `conformance-results-<plan>` artifact.

To read the logs in the suite interface, keep the containers after the run:

```bash
conformance/run.sh --keep
```

Open `https://localhost.emobix.co.uk:8443/`, and accept its self-signed certificate.
The script prints the `plan-detail.html` and `log-detail.html` links of each plan and module.
Stop the containers when done:

```bash
docker compose -f conformance/compose.yaml down --volumes
```

Some modules need a screenshot that a person reviews for a certification.
The browser commands of `config.json` and `dynamic.json` capture the page, and these modules end with `REVIEW`.
The runner counts `REVIEW` as passed.
The browser of the suite has no display, so it saves the HTML of the page, not an image.
The log of the module shows this HTML in the `page_source` field.
[Add screenshots to a plan](#add-screenshots-to-a-plan) explains how to get images.

Each Dynamic plan has six of them.
A person must check their screenshots for a certification:

- `oidcc-ensure-redirect-uri-in-authorization-request`, `oidcc-redirect-uri-query-mismatch` and `oidcc-redirect-uri-query-added`: the playground shows an error page.
- `oidcc-registration-logo-uri`, `oidcc-registration-policy-uri` and `oidcc-registration-tos-uri`: the persona page shows the client details.

Each run of the RP-Initiated Logout plan has eight of them, so each response type has its own screenshots.
A person must check their screenshots for a certification:

- `oidcc-rp-initiated-logout-bad-id-token-hint` and `oidcc-rp-initiated-logout-modified-id-token-hint`: the playground answers `invalid_request` to the invalid `id_token_hint`.
- `oidcc-rp-initiated-logout-no-id-token-hint`: the request has no `id_token_hint`, so the playground asks for a confirmation.
  The screenshot shows the confirmation page.
  The browser does not confirm.
- `oidcc-rp-initiated-logout-no-params` and `oidcc-rp-initiated-logout-only-state`: the playground also asks for a confirmation.
  The browser confirms, and the screenshot shows the logged-out page.
- `oidcc-rp-initiated-logout-no-post-logout-redirect-uri`, `oidcc-rp-initiated-logout-bad-post-logout-redirect-uri` and `oidcc-rp-initiated-logout-query-added-to-post-logout-redirect-uri`: the `id_token_hint` is valid, but the request has no `post_logout_redirect_uri`, or one that the client did not register.
  The playground logs out at once and shows the logged-out page, with no redirection.

The Back-Channel Logout plan has none.
Its logout module checks the logout token that the playground sends to the suite.
Then it checks the redirection to the `post_logout_redirect_uri`.
The playground posts the logout token to the suite nginx, at a private address.
It trusts the nginx certificate of `conformance/tls/`, and `snapshot.json` allows the private addresses with `outbound_private_addresses`.

## Run the plans on a remote suite

The plans can also run on a remote suite, such as the [certification instance](https://www.certification.openid.net/), against a deployed playground.
Create an API token in the interface of the suite, then run:

```bash
CONFORMANCE_TOKEN=<token> CONFORMANCE_TARGET=https://auth-server.example \
    conformance/run.sh --remote hybrid
```

`just conformance-remote hybrid` runs the same command.

- `CONFORMANCE_TARGET` is the URL of the playground under test. It is required.
- `CONFORMANCE_TOKEN` is the API token of the suite. It is required.
- `CONFORMANCE_SERVER` is the URL of the suite. It defaults to `https://www.certification.openid.net/`.

With `--remote`, the script starts no container, and checks the TLS certificate of the suite.
Every plan registers its clients with dynamic registration, and uses `dynamic.json`.
This config has no alias, so the suite runs three modules of a plan at a time.

The playground under test needs these settings:

- dynamic client registration open to any client;
- PKCE required for public clients only;
- end session and back-channel logout enabled, for the logout plans.

The script rotates the keys of the playground with `POST /admin/api/keys/rotate`, for `oidcc-server-rotate-keys`.
The playground under test must accept this request from the machine that runs the script.

## Run modules again in a plan

A certification needs one plan where every module passes.
`--plan` runs modules again in an existing plan, instead of creating a new plan:

```bash
conformance/run.sh --remote --plan <plan id>
conformance/run.sh --remote --plan <plan id> oidcc-server-rotate-keys
conformance/run.sh --remote --plan <plan id> "oidcc-userinfo-get[response_type=code id_token]"
```

The plan id is in the `plan-detail.html` link that the script prints.

- Without a module, the script runs again each module that did not finish, or whose failures, warnings or skip are not in the expected files.
- A module name runs again this module in every variant of the plan.
  Add the variant keys, as the script prints them, to choose some variants only.

Before it starts `oidcc-server-rotate-keys`, the script rotates the keys of the playground.
It runs this module after the other modules.

Then the script lists the modules of the plan that still need attention.
When it ran modules again, it exports the plan to `conformance/results/`.
It exits with 0 when no module needs attention.
It refuses a plan that is published for certification.

Without `--remote`, `--plan` uses the local suite.
The suite must still run: start the first run with `--keep`.

## Add screenshots to a plan

`--screenshots` adds an image to each `REVIEW` module of an existing plan:

```bash
conformance/run.sh --remote --screenshots --plan <plan id>
```

For each saved page, the script renders the HTML in Chromium, with the styles of the playground.
It uploads the image to the log of the module, as a new entry.
Then it exports the plan to `conformance/results/`.

- The first run installs Chromium for Playwright.
- A page gets no image when one of its resources does not load, for example when the playground is down.
  The script goes on with the other modules, then exits with 1.
- A page that already has an image gets no new one, so the command can run again.
- The suite takes at most two images for each module.

Without `--remote`, `--screenshots` uses the local suite, as `--plan` does.
The runs of the CI add no screenshots.

## Update the suite version

The suite tag is the default value of `SUITE_TAG` in `compose.yaml`, in the image of the `server` and `nginx` services.
`run.sh` downloads the runner files of the same tag.
To try another tag without editing the file, set `SUITE_TAG` in the environment of `run.sh`.

1. List the tags of the suite images:

   ```bash
   curl -s "https://gitlab.com/api/v4/projects/openid%2Fconformance-suite/registry/repositories?tags=true" \
     | python3 -c "import json,re,sys; [print(r['path'], sorted((t['name'] for t in r['tags'] if t['name'].startswith('release-v')), key=lambda n: [int(x) for x in re.findall(r'\d+', n)])[-3:]) for r in json.load(sys.stdin)]"
   ```

2. Pick the newest `release-v*` tag that both `openid/conformance-suite` and `openid/conformance-suite/nginx` have.
3. Set it in the two image names of `compose.yaml`.
4. Compare `compose.yaml` with `docker-compose-prebuilt.yml` of the suite at this tag.
5. Run `conformance/run.sh`, and update the expected files if the new version finds other results.

The script downloads the runner files of a tag once, into `conformance/.cache/<tag>/`.
For a tag that moves, such as `unstable`, remove this folder to get the new files.
The runner files of an older tag also stay in `conformance/.cache/`.
Remove the folder to free the space.

## Update the expected results

`expected-failures/<plan>.json` lists the known failures and warnings of a plan, in the format of the suite runner.
`<plan>` is the short name of the plan, such as `basic` or `formpost-hybrid`.
A plan with no entry has no file.
`run.sh` merges the files of the plans it runs.
The runner fails on an entry that no test of the run matches, so each entry goes in the file of the plan that runs its module.
If several plans run the module, copy the entry into each file.
Keep every key of the variant that the script prints, such as `response_mode`.
An entry with fewer keys also matches the modules of other plans, and a run of these plans then reports the other entry as unused.
Each entry gives the test module, its variant, the block, the condition and the expected result.
`run.sh` ignores its `configuration-filename`: the file of the plan already limits the entry.
Its `comment` says why the result happens.
It only lists Authlib gaps, limits of the bench, and the features that the playground does not support yet.
Any other failure that comes from the playground gets a fix, not an entry.

When an Authlib release fixes a finding:

1. Update Authlib in `uv.lock`.
2. Run `conformance/run.sh`.
   The runner reports each fixed entry as `Expected failure did not happen` or `Expected warning did not happen`.
3. Remove these entries from the files of `expected-failures/`.
4. Run `conformance/run.sh` again. It exits with 0.

No file holds the failure of `oidcc-server-rotate-keys`.
The runner starts this module before any key rotation, so `run.sh` gives the runner an expected failure for it.
Then `run.sh` runs the module again after a rotation, without this entry.

To add an entry, copy the template that the script prints into the file of the plan, and replace its `comment`.
To add a file, create `expected-failures/<plan>.json` with a JSON list.

`expected-skips/<plan>.json` lists the modules that the suite is expected to skip, in the same format and with the same rules.
No plan has one today.

## Test values

`snapshot.json` is the state of the playground under test.
It holds the configuration, one persona, the three clients of `config.json`, and a signing key.
The configuration turns on the registration endpoint, with the initial access token that `dynamic.json` uses.
The static clients have the `offline_access` scope, so the suite can refresh with the scope it asked for.
The client secrets and the private key are public test values.
Never use them outside this bench.
