# Manage the server from the command line

This page is for people who configure a server without its web interface, for example from a script.
It covers the `auth-server-playground` command.
The [README](../README.md) tells how to install the server.
The meaning of each value is in [Features](features.md).

The command works on the database of the server, so run it on the same machine, with the same environment variables.
It loads `.env` from the current directory.
A running server uses the change at its next request.

## Run it in a container

The Docker image holds the command:

```bash
podman exec <CONTAINER> auth-server-playground server show
```

Add `-i` to give a file on the standard input:

```bash
podman exec -i <CONTAINER> auth-server-playground snapshot import - --yes < snapshot.json
```

## Change the server configuration

Print the configuration, then change some values:

```bash
auth-server-playground server show
auth-server-playground server set \
    --subject-types-supported public --subject-types-supported pairwise \
    --request-uri-parameter-supported
```

The other values do not change.
`server reset` restores the defaults.
`server renew-initial-access-token` replaces the initial access token.

## Give the values

The options follow these rules, for the server, the clients and the personas:

- An option has the name of its attribute: `--redirect-uris` sets `redirect_uris`.
- A repeated option replaces the whole list.
- An empty value clears the attribute: `--client-uri ""`.
- `--no-` turns a boolean off: `--no-revocation-enabled`.

`--help` lists the options of a command, with their accepted values.

A generated ID can start with a dash.
Put `--` before it, after the options:

```bash
auth-server-playground client delete --yes -- <ID>
```

## Rotate the signing keys

```bash
auth-server-playground key list
auth-server-playground key rotate
auth-server-playground key delete <KID>
```

`key rotate RS256` rotates the key of one algorithm.

## Manage the clients

```bash
auth-server-playground client create --client-name Demo --redirect-uris https://client.example/callback
auth-server-playground client set <ID> --scope "openid profile"
auth-server-playground client regenerate-secret <ID>
auth-server-playground client delete <ID>
auth-server-playground client delete-dynamic
```

Without other options, a new client uses the authorization code grant and `client_secret_basic`.
`--jwks` takes the path of a JSON file, or `-` for the standard input.

## Manage the personas

```bash
auth-server-playground persona create --name Carol --preferred-username carol
auth-server-playground persona create-random --locale fr_FR
auth-server-playground persona set carol --address-locality Lyon --extra-claims '{"team": "blue"}'
auth-server-playground persona revoke-consent carol <CLIENT_ID>
auth-server-playground persona delete carol
```

A persona is found by its `sub`, then by its `preferred_username`.
`--extra-claims` replaces all the claims that have no option.

## Save and restore everything

```bash
auth-server-playground snapshot export snapshot.json
auth-server-playground snapshot import snapshot.json
```

The file holds the client secrets and the private keys: keep it private.

## Use it in a script

- The commands print JSON on the standard output, and messages on the standard error.
- The commands that delete or replace data ask for a confirmation. `--yes` skips it. Without a terminal, they stop without `--yes`.
- The exit code is 2 for a refused value, and 1 for an unknown object or a refused confirmation.
